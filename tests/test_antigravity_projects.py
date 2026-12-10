from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from agent_bridge import antigravity_projects as ap
from agent_bridge.adapters.acp import AcpAdapter
from agent_bridge.config import AgentConfig
from agent_bridge.models import Session


def _write_project(projects_dir: Path, project_id: str, payload: dict) -> Path:
    projects_dir.mkdir(parents=True, exist_ok=True)
    path = projects_dir / f"{project_id}.json"
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return path


def test_folder_uri_to_path_handles_windows_posix_and_non_file():
    if os.name == "nt":
        assert ap.folder_uri_to_path("file:///d%3A/%E4%B8%AD%E6%96%87%E9%A1%B9%E7%9B%AE") == Path(
            "d:\\中文项目"
        )
        assert ap.folder_uri_to_path("file:///D:/work/my-app") == Path("D:\\work\\my-app")
        assert ap.folder_uri_to_path("file://E:/work/demo") == Path("E:\\work\\demo")
        assert ap.folder_uri_to_path("file://localhost/D:/work/my-app") == Path("D:\\work\\my-app")
    else:
        assert ap.folder_uri_to_path("file:///tmp/demo") == Path("/tmp/demo")
    assert ap.folder_uri_to_path("https://example.com/repo") is None
    assert ap.folder_uri_to_path("not-a-uri") is None


def test_find_matching_project_id_matches_exact_ancestor_and_respects_boundaries(tmp_path):
    projects_dir = tmp_path / ".gemini" / "config" / "projects"
    root = tmp_path / "work"
    cjk_proj = root / "中文项目"
    cjk_sub = cjk_proj / "中文项目"
    nested = cjk_proj / "nested"
    alpha = root / "alpha"
    alpha_x = root / "alpha-x"
    for folder in (cjk_sub, nested, alpha, alpha_x):
        folder.mkdir(parents=True)

    _write_project(
        projects_dir,
        "default-cli-project",
        {
            "id": "default-cli-project",
            "name": "CLI Project",
            "projectResources": {"resources": [{"folderUri": cjk_proj.as_uri()}]},
        },
    )
    _write_project(
        projects_dir,
        "sidecar-1",
        {
            "id": "sidecar-1",
            "name": "swarm/swarm_board",
            "sidecar": {"sidecarId": "swarm/swarm_board"},
            "projectResources": {"resources": [{"folderUri": cjk_proj.as_uri()}]},
        },
    )
    _write_project(
        projects_dir,
        "proj-cjk",
        {
            "id": "proj-cjk",
            "name": "中文项目",
            "projectResources": {"resources": [{"folderUri": cjk_proj.as_uri()}]},
            "isWorkspaceOnly": False,
        },
    )
    _write_project(
        projects_dir,
        "proj-nested",
        {
            "id": "proj-nested",
            "name": "nested",
            "projectResources": {"resources": [{"gitFolder": {"folderUri": nested.as_uri()}}]},
            "isWorkspaceOnly": False,
        },
    )
    _write_project(
        projects_dir,
        "proj-alpha",
        {
            "id": "proj-alpha",
            "name": "alpha",
            "projectResources": {"resources": [{"folderUri": alpha.as_uri()}]},
            "isWorkspaceOnly": False,
        },
    )
    (projects_dir / "broken.json").write_text("{not valid json", encoding="utf-8")
    _write_project(
        projects_dir,
        "..escape",
        {
            "id": "../escape",
            "name": "bad",
            "projectResources": {"resources": [{"folderUri": cjk_proj.as_uri()}]},
        },
    )

    assert ap.find_matching_project_id(cjk_proj, projects_dir) == "proj-cjk"
    if os.name == "nt":
        assert ap.find_matching_project_id(str(cjk_proj).upper(), projects_dir) == "proj-cjk"
    assert ap.find_matching_project_id(cjk_sub, projects_dir) == "proj-cjk"
    assert ap.find_matching_project_id(nested, projects_dir) == "proj-nested"
    assert ap.find_matching_project_id(alpha, projects_dir) == "proj-alpha"
    assert ap.find_matching_project_id(alpha_x, projects_dir) is None
    assert ap.find_matching_project_id(tmp_path / "unregistered", projects_dir) is None


def test_find_matching_project_id_tie_breaks_non_workspace_and_id(tmp_path):
    projects_dir = tmp_path / "projects"
    target = tmp_path / "repo"
    target.mkdir()

    _write_project(
        projects_dir,
        "proj-b",
        {
            "id": "proj-b",
            "projectResources": {"resources": [{"folderUri": target.as_uri()}]},
            "isWorkspaceOnly": True,
        },
    )
    _write_project(
        projects_dir,
        "proj-c",
        {
            "id": "proj-c",
            "projectResources": {"resources": [{"folderUri": target.as_uri()}]},
            "isWorkspaceOnly": False,
        },
    )
    _write_project(
        projects_dir,
        "proj-a",
        {
            "id": "proj-a",
            "projectResources": {"resources": [{"folderUri": target.as_uri()}]},
            "isWorkspaceOnly": False,
        },
    )

    assert ap.find_matching_project_id(target, projects_dir) == "proj-a"


def test_parse_agy_acp_command_and_prepare_args(tmp_path):
    home_dir = tmp_path / "home"
    projects_dir = home_dir / ".gemini" / "config" / "projects"
    work = tmp_path / "Agent-Bridge"
    work.mkdir()
    _write_project(
        projects_dir,
        "proj-ab",
        {
            "id": "proj-ab",
            "name": "Agent-Bridge",
            "projectResources": {"resources": [{"gitFolder": {"folderUri": work.as_uri()}}]},
            "isWorkspaceOnly": False,
        },
    )

    # Standard desktop pool flags (`--app-data-dir antigravity`)
    cmd = [r"C:\tools\agy\agy.exe", "acp", "--dangerously-skip-permissions", "--app-data-dir", "antigravity"]
    updated = ap.prepare_agy_project_args(cmd, str(work), home_dir=home_dir)
    assert updated == [*cmd, "--cli_dir_name", "agent-bridge-projects/proj-ab"]
    marker = home_dir / ".gemini" / "antigravity" / "agent-bridge-projects" / "proj-ab" / "cache" / "default_project_id.txt"
    assert marker.read_text(encoding="utf-8") == "proj-ab\n"

    # `--app_data_dir=<abs>` form
    custom_app = tmp_path / "custom-app"
    cmd_eq = ["agy", "acp", f"--app_data_dir={custom_app}"]
    updated_eq = ap.prepare_agy_project_args(cmd_eq, str(work), home_dir=home_dir)
    assert updated_eq == [*cmd_eq, "--cli_dir_name", "agent-bridge-projects/proj-ab"]
    assert (
        custom_app / "agent-bridge-projects" / "proj-ab" / "cache" / "default_project_id.txt"
    ).read_text(encoding="utf-8") == "proj-ab\n"

    # Without `--app-data-dir`, leave isolated CLI worker untouched.
    isolated = ["agy", "acp", "--dangerously-skip-permissions"]
    assert ap.prepare_agy_project_args(isolated, str(work), home_dir=home_dir) == isolated

    # Explicit `--cli_dir_name` is never overridden.
    explicit = [*cmd, "--cli_dir_name", "custom-cli"]
    assert ap.prepare_agy_project_args(explicit, str(work), home_dir=home_dir) == explicit

    # Non-agy ACP worker is untouched.
    other = ["python", "echo_agent.py", "--app-data-dir", "antigravity"]
    assert ap.prepare_agy_project_args(other, str(work), home_dir=home_dir) == other

    # Unmatched cwd under tmp_path (%TEMP%) falls back cleanly without creating a project.
    unmatched = tmp_path / "other"
    unmatched.mkdir()
    assert ap.prepare_agy_project_args(cmd, str(unmatched), home_dir=home_dir) == cmd
    assert not any(
        p.name not in {"proj-ab.json"} for p in projects_dir.glob("*.json")
    )


def test_path_to_folder_uri_round_trips_cjk_and_ascii():
    if os.name == "nt":
        assert ap.path_to_folder_uri(r"D:\中文项目") == "file:///d%3A/%E4%B8%AD%E6%96%87%E9%A1%B9%E7%9B%AE"
        assert ap.path_to_folder_uri(r"D:\my-workspace") == "file:///d%3A/my-workspace"
        assert ap.folder_uri_to_path(ap.path_to_folder_uri(r"D:\中文项目")) == Path(r"d:\中文项目")
    else:
        uri = ap.path_to_folder_uri("/tmp/中文项目")
        assert uri == "file:///tmp/%E4%B8%AD%E6%96%87%E9%A1%B9%E7%9B%AE"
        assert ap.folder_uri_to_path(uri) == Path("/tmp/中文项目")


def test_prepare_agy_project_args_auto_creates_non_git_and_git_projects(tmp_path):
    home_dir = tmp_path / "home"
    projects_dir = home_dir / ".gemini" / "config" / "projects"
    non_git = tmp_path / "新业务目录"
    non_git_sub = non_git / "sub"
    non_git_sub.mkdir(parents=True)
    git_repo = tmp_path / "my-git-repo"
    (git_repo / ".git").mkdir(parents=True)

    cmd = ["agy", "acp", "--app-data-dir", "antigravity"]

    # Non-git folder creates folderUri project and reuses it for subdirectories
    updated = ap.prepare_agy_project_args(cmd, str(non_git), home_dir=home_dir, skip_temp_dirs=False)
    assert updated[:-2] == cmd
    assert updated[-2] == "--cli_dir_name"
    pid_non_git = updated[-1].split("/", 1)[1]
    assert uuid.UUID(pid_non_git).version == 4

    proj_data = json.loads((projects_dir / f"{pid_non_git}.json").read_text(encoding="utf-8"))
    assert proj_data == {
        "id": pid_non_git,
        "name": "新业务目录",
        "projectResources": {"resources": [{"folderUri": ap.path_to_folder_uri(non_git)}]},
        "permissionGrants": {"v2Migrated": True},
        "settings": {},
        "isWorkspaceOnly": False,
    }
    marker = home_dir / ".gemini" / "antigravity" / "agent-bridge-projects" / pid_non_git / "cache" / "default_project_id.txt"
    assert marker.read_text(encoding="utf-8") == f"{pid_non_git}\n"

    # Re-running on same folder or subdirectory reuses the same project id
    assert ap.prepare_agy_project_args(cmd, str(non_git_sub), home_dir=home_dir, skip_temp_dirs=False) == updated
    assert len(list(projects_dir.glob("*.json"))) == 1

    # Git folder creates gitFolder.folderUri
    updated_git = ap.prepare_agy_project_args(cmd, str(git_repo), home_dir=home_dir, skip_temp_dirs=False)
    pid_git = updated_git[-1].split("/", 1)[1]
    assert pid_git != pid_non_git
    git_data = json.loads((projects_dir / f"{pid_git}.json").read_text(encoding="utf-8"))
    assert git_data["name"] == "my-git-repo"
    assert git_data["projectResources"] == {
        "resources": [{"gitFolder": {"folderUri": ap.path_to_folder_uri(git_repo)}}]
    }
    assert len(list(projects_dir.glob("*.json"))) == 2


def test_ensure_project_id_skips_root_and_degrades_on_write_error(tmp_path, monkeypatch):
    projects_dir = tmp_path / "projects"
    root = Path(tmp_path.anchor)
    assert ap.ensure_project_id(root, projects_dir, skip_temp_dirs=False) is None
    assert not projects_dir.exists()

    work = tmp_path / "repo"
    work.mkdir()

    def fail_write(*args, **kwargs):
        raise OSError("read-only")

    monkeypatch.setattr(ap, "atomic_write_json", fail_write)
    assert ap.ensure_project_id(work, projects_dir, skip_temp_dirs=False) is None
    assert not list(projects_dir.glob("*.json")) if projects_dir.exists() else True


def test_prepare_agy_project_args_degrades_on_write_error(tmp_path, monkeypatch):
    home_dir = tmp_path / "home"
    projects_dir = home_dir / ".gemini" / "config" / "projects"
    work = tmp_path / "proj"
    work.mkdir()
    _write_project(
        projects_dir,
        "proj-1",
        {"id": "proj-1", "projectResources": {"resources": [{"folderUri": work.as_uri()}]}},
    )

    def fail_write(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(ap, "atomic_write_text", fail_write)
    cmd = ["agy", "acp", "--app-data-dir", "antigravity"]
    assert ap.prepare_agy_project_args(cmd, str(work), home_dir=home_dir) == cmd


@pytest.mark.asyncio
async def test_acp_adapter_spawn_resolves_project(tmp_path, monkeypatch):
    seen_commands: list[list[str]] = []

    def fake_prepare(cmd, cwd):
        return [*cmd, "--cli_dir_name", "agent-bridge-projects/proj-test"]

    class FakeProc:
        def __init__(self):
            self.pid = 4242
            self.returncode = None
            self.stdin = SimpleNamespace()
            self.stdout = SimpleNamespace()
            self.stderr = None

        def terminate(self):
            self.returncode = 0

        async def wait(self):
            self.returncode = 0
            return 0

    async def fake_exec(*args, **kwargs):
        seen_commands.append(list(args))
        return FakeProc()

    fake_conn = SimpleNamespace(
        initialize=AsyncMock(
            return_value=SimpleNamespace(
                protocol_version=1,
                agent_info=SimpleNamespace(name="Antigravity ACP Server", version="1.5.26"),
                agent_capabilities=SimpleNamespace(
                    load_session=True,
                    session_capabilities=SimpleNamespace(
                        resume={},
                        close={},
                        additional_directories={},
                    ),
                ),
            )
        ),
        new_session=AsyncMock(return_value=SimpleNamespace(session_id="native-1", config_options=[])),
        close=AsyncMock(),
    )

    monkeypatch.setattr("agent_bridge.adapters.acp.prepare_agy_project_args", fake_prepare)
    monkeypatch.setattr("agent_bridge.adapters.acp.resolve_command", lambda cmd, _fb: list(cmd))
    monkeypatch.setattr("agent_bridge.adapters.acp.asyncio.create_subprocess_exec", fake_exec)
    monkeypatch.setattr("agent_bridge.adapters.acp.connect_to_agent", lambda *_a, **_kw: fake_conn)

    adapter = AcpAdapter(
        AgentConfig(
            name="antigravity-acp-desktop",
            protocol="acp",
            command=["agy", "acp", "--app-data-dir", "antigravity"],
            revivable=True,
        ),
        tmp_path,
    )
    work = tmp_path / "work"
    work.mkdir()
    session = Session(session_id="sess_1", agent="antigravity-acp-desktop", cwd=str(work))

    await adapter._spawn(session)
    assert "--cli_dir_name" in seen_commands[-1]
    assert "agent-bridge-projects/proj-test" in seen_commands[-1]
    await adapter.shutdown(session)
