from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import tempfile
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

from agent_bridge.persist import atomic_write_json, atomic_write_text, file_lock

log = logging.getLogger(__name__)

PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
CLI_PROJECTS_SUBDIR = "agent-bridge-projects"
_DEFAULT_CLI_PROJECT_ID = "default-cli-project"

_APP_DATA_FLAGS = frozenset({"--app-data-dir", "--app_data_dir", "-app-data-dir", "-app_data_dir"})
_GEMINI_DIR_FLAGS = frozenset({"--gemini-dir", "--gemini_dir", "-gemini-dir", "-gemini_dir"})
_CLI_DIR_FLAGS = frozenset({"--cli-dir-name", "--cli_dir_name", "-cli-dir-name", "-cli_dir_name"})


@dataclass(frozen=True)
class AgyAcpFlags:
    """Resolved Antigravity ACP data directories parsed from a worker command."""

    app_data_path: Path
    gemini_root: Path


def _match_flag_value(
    args: Sequence[str],
    index: int,
    flag_names: frozenset[str],
) -> tuple[bool, str | None, int]:
    """Match a `--flag=val` or `--flag val` entry in ``args``."""
    token = args[index]
    if "=" in token:
        name, value = token.split("=", 1)
        if name in flag_names:
            return True, value, index + 1
        return False, None, index + 1
    if token in flag_names:
        if index + 1 < len(args):
            return True, args[index + 1], index + 2
        return True, "", index + 1
    return False, None, index + 1


def parse_agy_acp_command(
    cmd: Sequence[str],
    *,
    home_dir: Path | None = None,
) -> AgyAcpFlags | None:
    """Return resolved Antigravity directories when ``cmd`` targets an ``agy acp`` data dir.

    Returns ``None`` if ``cmd`` is not ``agy acp``, if ``--app-data-dir`` /
    ``--app_data_dir`` is absent or empty, or if ``--cli_dir_name`` /
    ``--cli-dir-name`` is already specified.
    """
    if len(cmd) < 2:
        return None
    if Path(cmd[0]).stem.lower() != "agy" or cmd[1] != "acp":
        return None

    app_data_dir: str | None = None
    gemini_dir: str | None = None
    i = 2
    while i < len(cmd):
        matched_cli, _, next_i = _match_flag_value(cmd, i, _CLI_DIR_FLAGS)
        if matched_cli:
            return None
        matched_app, app_val, next_i = _match_flag_value(cmd, i, _APP_DATA_FLAGS)
        if matched_app:
            app_data_dir = app_val
            i = next_i
            continue
        matched_gem, gem_val, next_i = _match_flag_value(cmd, i, _GEMINI_DIR_FLAGS)
        if matched_gem:
            gemini_dir = gem_val
            i = next_i
            continue
        i += 1

    if not app_data_dir or not app_data_dir.strip():
        return None

    home = home_dir if home_dir is not None else Path.home()
    if gemini_dir and gemini_dir.strip():
        gem_path = Path(gemini_dir.strip())
        gemini_root = gem_path if gem_path.is_absolute() else (home / gem_path)
    else:
        gemini_root = home / ".gemini"

    app_path = Path(app_data_dir.strip())
    app_data_path = app_path if app_path.is_absolute() else (gemini_root / app_path)
    return AgyAcpFlags(app_data_path=app_data_path, gemini_root=gemini_root)


def folder_uri_to_path(uri: str) -> Path | None:
    """Decode a local ``file://`` workspace URI into a normalized ``Path``."""
    if not isinstance(uri, str):
        return None
    stripped = uri.strip()
    if not stripped.lower().startswith("file:"):
        return None

    raw = stripped[5:]
    decoded = "/".join(unquote(part) for part in raw.split("/")).replace("\\", "/")

    host_match = re.match(r"^//([^/]*)(/.*)$", decoded)
    if host_match:
        host, rest = host_match.group(1), host_match.group(2)
        if re.match(r"^[A-Za-z]:$", host):
            decoded = host + rest
        elif not host or host.lower() == "localhost":
            decoded = rest
        else:
            decoded = "/" + rest

    if re.match(r"^/*[A-Za-z]:", decoded):
        decoded = re.sub(r"^/+", "", decoded)
        if len(decoded) == 2 and decoded[1] == ":":
            decoded += "/"
    else:
        decoded = "/" + decoded.lstrip("/")

    return Path(os.path.normpath(decoded))


def path_to_folder_uri(path: str | Path) -> str:
    """Encode a local filesystem path into Antigravity's canonical ``file://`` URI."""
    raw = Path(path)
    try:
        resolved = raw.resolve()
    except OSError:
        resolved = Path(os.path.normpath(os.path.abspath(str(raw))))
    drive = resolved.drive
    if len(drive) == 2 and drive[1] == ":":
        drive_seg = f"{drive[0].lower()}%3A"
        tail = [quote(part, safe="-._~") for part in resolved.parts[1:]]
        return f"file:///{drive_seg}/{'/'.join(tail)}" if tail else f"file:///{drive_seg}"
    tail = [quote(part, safe="-._~") for part in resolved.parts[1:]]
    return "file:///" + "/".join(tail)


def _path_parts(path: Path) -> tuple[str, ...]:
    normalized = os.path.normcase(os.path.normpath(str(path)))
    return Path(normalized).parts


def _candidate_path_parts(path: str | Path, *, make_abs: bool = False) -> list[tuple[str, ...]]:
    raw_path = Path(path)
    base = Path(os.path.normpath(os.path.abspath(str(raw_path)))) if make_abs else Path(os.path.normpath(str(raw_path)))
    candidates = [base]
    try:
        resolved = raw_path.resolve()
    except OSError:
        resolved = None
    if resolved is not None:
        candidates.append(resolved)

    seen: set[tuple[str, ...]] = set()
    out: list[tuple[str, ...]] = []
    for candidate in candidates:
        parts = _path_parts(candidate)
        if parts not in seen:
            seen.add(parts)
            out.append(parts)
    return out


def _system_temp_roots() -> list[Path]:
    raw_values = [
        tempfile.gettempdir(),
        os.environ.get("TMP"),
        os.environ.get("TEMP"),
        os.environ.get("TMPDIR"),
    ]
    roots: list[Path] = []
    for value in raw_values:
        if not value or not value.strip():
            continue
        candidate = Path(value.strip())
        roots.append(candidate)
        with contextlib.suppress(OSError):
            roots.append(candidate.resolve())
    return roots


def is_temp_directory(path: str | Path, temp_roots: Sequence[Path] | None = None) -> bool:
    """Return True when ``path`` equals or resides inside a system temp directory."""
    roots = _system_temp_roots() if temp_roots is None else list(temp_roots)
    if not roots:
        return False
    path_variants = _candidate_path_parts(path, make_abs=True)
    root_variants: list[tuple[str, ...]] = []
    for root in roots:
        root_variants.extend(_candidate_path_parts(root, make_abs=True))
    for p_parts in path_variants:
        for r_parts in root_variants:
            if r_parts and len(p_parts) >= len(r_parts) and p_parts[: len(r_parts)] == r_parts:
                return True
    return False


def _extract_resource_uris(data: dict[str, Any]) -> list[str]:
    project_resources = data.get("projectResources")
    if not isinstance(project_resources, dict):
        return []
    resources = project_resources.get("resources")
    if not isinstance(resources, list):
        return []
    uris: list[str] = []
    for item in resources:
        if not isinstance(item, dict):
            continue
        for container in (item, item.get("gitFolder"), item.get("workspace")):
            if isinstance(container, dict):
                folder_uri = container.get("folderUri")
                if isinstance(folder_uri, str) and folder_uri.strip():
                    uris.append(folder_uri)
    return uris


def find_matching_project_id(cwd: str | Path, projects_dir: Path) -> str | None:
    """Return the Antigravity project id matching ``cwd``, or ``None``.

    Reads ``<projects_dir>/*.json`` without modifying any Antigravity files.
    Prefers exact folder matches, then the deepest registered ancestor folder
    by path components, then non-workspace-only projects, then smallest id.
    """
    if not projects_dir.is_dir():
        return None

    cwd_variants = _candidate_path_parts(cwd, make_abs=True)
    if not cwd_variants:
        return None

    try:
        entries = sorted(projects_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return None

    best_rank: tuple[int, int, int, str] | None = None
    best_id: str | None = None

    for entry in entries:
        if not entry.name.endswith(".json") or not entry.is_file():
            continue
        try:
            data = json.loads(entry.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        if data.get("sidecar"):
            continue

        raw_id = data.get("id")
        project_id = raw_id if isinstance(raw_id, str) and raw_id else entry.stem
        if (
            not PROJECT_ID_RE.match(project_id)
            or project_id in {".", "..", _DEFAULT_CLI_PROJECT_ID}
        ):
            continue
        if not (projects_dir / f"{project_id}.json").is_file():
            continue

        is_workspace_only = bool(data.get("isWorkspaceOnly", False))
        for uri in _extract_resource_uris(data):
            folder = folder_uri_to_path(uri)
            if folder is None:
                continue
            for folder_parts in _candidate_path_parts(folder):
                if not folder_parts:
                    continue
                for cwd_parts in cwd_variants:
                    if (
                        len(cwd_parts) >= len(folder_parts)
                        and cwd_parts[: len(folder_parts)] == folder_parts
                    ):
                        is_exact = len(cwd_parts) == len(folder_parts)
                        rank = (
                            0 if is_exact else 1,
                            -len(folder_parts),
                            1 if is_workspace_only else 0,
                            project_id,
                        )
                        if best_rank is None or rank < best_rank:
                            best_rank = rank
                            best_id = project_id

    return best_id


def _create_project_record(cwd_path: Path, projects_dir: Path) -> str:
    project_id = str(uuid.uuid4())
    folder_uri = path_to_folder_uri(cwd_path)
    resource: dict[str, Any] = (
        {"gitFolder": {"folderUri": folder_uri}}
        if (cwd_path / ".git").exists()
        else {"folderUri": folder_uri}
    )
    payload: dict[str, Any] = {
        "id": project_id,
        "name": cwd_path.name,
        "projectResources": {"resources": [resource]},
        "permissionGrants": {"v2Migrated": True},
        "settings": {},
        "isWorkspaceOnly": False,
    }
    atomic_write_json(projects_dir / f"{project_id}.json", payload)
    log.info("created Antigravity project %s (%s) for %s", project_id, cwd_path.name, cwd_path)
    return project_id


def ensure_project_id(
    cwd: str | Path,
    projects_dir: Path,
    *,
    lock_path: Path | None = None,
    skip_temp_dirs: bool = True,
) -> str | None:
    """Return the Antigravity project id for ``cwd``, creating one if unregistered.

    Skips bare filesystem roots, non-existent paths, and (when ``skip_temp_dirs``
    is True) system temp directories so throwaway workspaces fall back to
    ``default-cli-project``.
    """
    existing = find_matching_project_id(cwd, projects_dir)
    if existing is not None:
        return existing

    try:
        cwd_path = Path(cwd).resolve()
    except OSError:
        return None
    if not cwd_path.is_dir():
        return None
    if len(cwd_path.parts) <= 1 or not cwd_path.name:
        return None
    if skip_temp_dirs and is_temp_directory(cwd_path):
        return None

    try:
        lock_ctx = (
            file_lock(lock_path, timeout_sec=5.0)
            if lock_path is not None
            else contextlib.nullcontext()
        )
        with lock_ctx:
            existing = find_matching_project_id(cwd_path, projects_dir)
            if existing is not None:
                return existing
            return _create_project_record(cwd_path, projects_dir)
    except (OSError, TimeoutError) as exc:
        log.warning("could not create Antigravity project for %s: %s", cwd_path, exc)
        return None


def prepare_agy_project_args(
    cmd: Sequence[str],
    cwd: str | None,
    *,
    home_dir: Path | None = None,
    auto_create: bool = True,
    skip_temp_dirs: bool = True,
) -> list[str]:
    """Append ``--cli_dir_name`` for ``agy acp`` when ``cwd`` matches or gets a project."""
    base_cmd = list(cmd)
    if not cwd:
        return base_cmd

    flags = parse_agy_acp_command(base_cmd, home_dir=home_dir)
    if flags is None:
        return base_cmd

    projects_dir = flags.gemini_root / "config" / "projects"
    if auto_create:
        lock_path = flags.app_data_path / CLI_PROJECTS_SUBDIR / ".projects.lock"
        project_id = ensure_project_id(
            cwd,
            projects_dir,
            lock_path=lock_path,
            skip_temp_dirs=skip_temp_dirs,
        )
    else:
        project_id = find_matching_project_id(cwd, projects_dir)
    if project_id is None:
        return base_cmd

    cli_dir_name = f"{CLI_PROJECTS_SUBDIR}/{project_id}"
    marker = flags.app_data_path / CLI_PROJECTS_SUBDIR / project_id / "cache" / "default_project_id.txt"
    try:
        existing = marker.read_text(encoding="utf-8").strip() if marker.is_file() else None
        if existing != project_id:
            atomic_write_text(marker, f"{project_id}\n")
    except OSError as exc:
        log.warning("could not prepare Antigravity project marker %s: %s", marker, exc)
        return base_cmd

    return [*base_cmd, "--cli_dir_name", cli_dir_name]
