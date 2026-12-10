"""Tests for ACP ``additional_directories`` passthrough and ended-session follow-up guard."""

from __future__ import annotations

import json
import sys
import types
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx2
import pytest

from agent_bridge import server
from agent_bridge.config import AgentConfig
from agent_bridge.hub import create_app
from agent_bridge.hub_client import HubClient
from agent_bridge.models import ProcState
from agent_bridge.registry import Registry

ECHO_AGENT = str(Path(__file__).resolve().with_name("echo_agent.py"))


def _make_dirs(tmp_path: Path, *names: str) -> list[Path]:
    out = []
    for name in names:
        path = tmp_path / name
        path.mkdir()
        out.append(path)
    return out


def _echo_worker(marker: Path, *, revivable: bool = True, supports_additional_dirs: bool = True) -> AgentConfig:
    env: dict[str, str] = {"BRIDGE_ECHO_EVENTS_FILE": str(marker)}
    if supports_additional_dirs:
        env["BRIDGE_ECHO_ADDITIONAL_DIRS"] = "1"
    return AgentConfig(
        name="echo",
        protocol="acp",
        command=[sys.executable, ECHO_AGENT],
        env=env,
        revivable=revivable,
    )


def _events(marker: Path) -> list[dict[str, Any]]:
    if not marker.exists():
        return []
    return [json.loads(line) for line in marker.read_text(encoding="utf-8").splitlines() if line.strip()]


@asynccontextmanager
async def _running(registry: Registry):
    await registry.start()
    try:
        yield registry
    finally:
        await registry.stop()


@pytest.mark.asyncio
async def test_additional_directories_passed_to_new_session_and_deduplicated(bridge_home, tmp_path):
    primary, extra1, extra2 = _make_dirs(tmp_path, "primary", "extra1", "extra2")
    marker = tmp_path / "events.jsonl"
    registry = Registry.create(bridge_home)
    registry.config.agents["echo"] = _echo_worker(marker, revivable=True, supports_additional_dirs=True)
    registry.config.coordinator.mode = "auto"

    async with _running(registry):
        dispatched = await registry.dispatch_task(
            "echo",
            "hello",
            cwd=str(primary),
            additional_directories=[str(extra1), str(primary), str(extra2), str(extra1)],
        )
        expected = [str(extra1.resolve()), str(extra2.resolve())]
        assert dispatched["additional_directories"] == expected
        waited = await registry.wait_task(dispatched["task_id"], timeout_sec=15)
        assert waited["status"] == "completed", waited
        listed = {row["session_id"]: row for row in registry.list_sessions()}
        assert listed[dispatched["session_id"]]["additional_directories"] == expected

        # Follow-up omitting additional_directories inherits them and reuses the live process.
        follow = await registry.dispatch_task(
            "echo",
            "second",
            cwd=str(primary),
            session_id=dispatched["session_id"],
        )
        waited2 = await registry.wait_task(follow["task_id"], timeout_sec=15)
        assert waited2["status"] == "completed", waited2

    recorded = _events(marker)
    assert [row["event"] for row in recorded] == ["initialize", "new_session", "prompt", "prompt"]
    assert recorded[1]["additional_directories"] == expected


@pytest.mark.asyncio
async def test_additional_directories_change_restarts_live_session_and_reloads(bridge_home, tmp_path):
    primary, extra1, extra2, extra3 = _make_dirs(tmp_path, "primary", "extra1", "extra2", "extra3")
    marker = tmp_path / "events.jsonl"
    registry = Registry.create(bridge_home)
    registry.config.agents["echo"] = _echo_worker(marker, revivable=True, supports_additional_dirs=True)
    registry.config.coordinator.mode = "auto"

    async with _running(registry):
        first = await registry.dispatch_task(
            "echo",
            "turn1",
            cwd=str(primary),
            additional_directories=[str(extra1), str(extra2)],
        )
        waited1 = await registry.wait_task(first["task_id"], timeout_sec=15)
        assert waited1["status"] == "completed", waited1
        sid = first["session_id"]
        native_id = registry.sessions[sid].native_session_id
        assert native_id == "echo-session"

        # Adding extra3 and dropping extra1 reloads the live worker via session/load
        # on the same native session and warns about removed folders.
        second = await registry.dispatch_task(
            "echo",
            "turn2",
            cwd=str(primary),
            session_id=sid,
            additional_directories=[str(extra2), str(extra3)],
        )
        waited2 = await registry.wait_task(second["task_id"], timeout_sec=15)
        assert waited2["status"] == "completed", waited2
        assert registry.sessions[sid].native_session_id == native_id
        assert any("additional_directories removed" in w for w in waited2["warnings"])
        assert registry.sessions[sid].additional_directories == [str(extra2.resolve()), str(extra3.resolve())]

    recorded = _events(marker)
    assert [row["event"] for row in recorded] == [
        "initialize",
        "new_session",
        "prompt",
        "initialize",
        "load_session",
        "prompt",
    ]
    assert recorded[4]["session_id"] == native_id
    assert recorded[4]["additional_directories"] == [str(extra2.resolve()), str(extra3.resolve())]


@pytest.mark.asyncio
async def test_additional_directories_rejected_when_worker_lacks_capability(bridge_home, tmp_path):
    primary, extra1 = _make_dirs(tmp_path, "primary", "extra1")
    marker = tmp_path / "events.jsonl"
    registry = Registry.create(bridge_home)
    registry.config.agents["echo"] = _echo_worker(marker, revivable=True, supports_additional_dirs=False)
    registry.config.coordinator.mode = "auto"

    async with _running(registry):
        dispatched = await registry.dispatch_task(
            "echo",
            "hello",
            cwd=str(primary),
            additional_directories=[str(extra1)],
        )
        waited = await registry.wait_task(dispatched["task_id"], timeout_sec=15)
    assert waited["status"] == "failed"
    assert waited["failure"]["kind"] == "unsupported_config"
    assert "additionalDirectories" in waited["error"]
    assert [row["event"] for row in _events(marker)] == ["initialize"]


@pytest.mark.asyncio
async def test_additional_directories_change_refused_when_not_revivable(bridge_home, tmp_path):
    primary, extra1, extra2 = _make_dirs(tmp_path, "primary", "extra1", "extra2")
    marker = tmp_path / "events.jsonl"
    registry = Registry.create(bridge_home)
    registry.config.agents["echo"] = _echo_worker(marker, revivable=False, supports_additional_dirs=True)
    registry.config.coordinator.mode = "auto"

    async with _running(registry):
        first = await registry.dispatch_task(
            "echo",
            "turn1",
            cwd=str(primary),
            additional_directories=[str(extra1)],
        )
        waited1 = await registry.wait_task(first["task_id"], timeout_sec=15)
        assert waited1["status"] == "completed", waited1

        second = await registry.dispatch_task(
            "echo",
            "turn2",
            cwd=str(primary),
            session_id=first["session_id"],
            additional_directories=[str(extra1), str(extra2)],
        )
        waited2 = await registry.wait_task(second["task_id"], timeout_sec=15)
    assert waited2["status"] == "failed"
    assert waited2["failure"]["kind"] == "unsupported_config"
    assert "revivable = false" in waited2["error"]
    assert [row["event"] for row in _events(marker)] == ["initialize", "new_session", "prompt"]


@pytest.mark.asyncio
async def test_additional_directories_validation_and_non_acp_rejection(bridge_home, tmp_path):
    primary, extra1 = _make_dirs(tmp_path, "primary", "extra1")
    a_file = tmp_path / "file.txt"
    a_file.write_text("x", encoding="utf-8")
    registry = Registry.create(bridge_home)
    registry.config.coordinator.mode = "auto"

    async with _running(registry):
        with pytest.raises(ValueError, match="must be a list"):
            await registry.dispatch_task("kimi", "hi", cwd=str(primary), additional_directories="bad")  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="non-empty path string"):
            await registry.dispatch_task("kimi", "hi", cwd=str(primary), additional_directories=["   "])
        with pytest.raises(ValueError, match="must be an absolute path"):
            await registry.dispatch_task("kimi", "hi", cwd=str(primary), additional_directories=["rel/dir"])
        with pytest.raises(ValueError, match="does not exist"):
            await registry.dispatch_task(
                "kimi", "hi", cwd=str(primary), additional_directories=[str(tmp_path / "missing")]
            )
        with pytest.raises(ValueError, match="is not a directory"):
            await registry.dispatch_task(
                "kimi", "hi", cwd=str(primary), additional_directories=[str(a_file)]
            )
        with pytest.raises(ValueError, match="supports acp workers only"):
            await registry.dispatch_task("antigravity", "hi", cwd=str(primary), additional_directories=[str(extra1)])
        with pytest.raises(ValueError, match="supports acp workers only"):
            await registry.dispatch_task("codex", "hi", cwd=str(primary), additional_directories=[str(extra1)])


@pytest.mark.asyncio
async def test_hub_dispatch_forwards_additional_directories_and_rejects_ended_session(
    bridge_home, tmp_path, monkeypatch
):
    primary, extra1 = _make_dirs(tmp_path, "primary", "extra1")
    marker = tmp_path / "events.jsonl"
    registry = Registry.create(bridge_home)
    registry.config.agents["echo"] = _echo_worker(marker, revivable=True, supports_additional_dirs=True)
    app = create_app(registry, token="test-token", url="http://127.0.0.1:0")
    original = httpx2.AsyncClient

    async with app.router.lifespan_context(app):
        transport = httpx2.ASGITransport(app=app)
        monkeypatch.setattr(
            httpx2,
            "AsyncClient",
            lambda **kwargs: original(transport=transport, **kwargs),
        )
        proxy = HubClient("http://hub.local", "test-token")
        ctx = types.SimpleNamespace(request_context=types.SimpleNamespace(lifespan_context=proxy))

        dispatched = await server.dispatch_task(
            ctx,
            agent="echo",
            message="hello via hub",
            cwd=str(primary),
            additional_directories=[str(extra1)],
            user_requested=True,
        )
        assert dispatched["ok"] is True, dispatched
        waited = await server.wait_task(ctx, task_id=dispatched["task_id"], timeout_sec=15)
        assert waited["status"] == "completed", waited

        ended = await server.end_session(ctx, session_id=dispatched["session_id"])
        assert ended["ok"] is True
        assert ended["proc_state"] == ProcState.dead.value

        follow = await server.dispatch_task(
            ctx,
            agent="echo",
            message="after end",
            cwd=str(primary),
            session_id=dispatched["session_id"],
            user_requested=True,
        )
        assert follow["ok"] is False
        assert "has been ended" in follow["error"]

    recorded = _events(marker)
    assert [row["event"] for row in recorded] == ["initialize", "new_session", "prompt"]
    assert recorded[1]["additional_directories"] == [str(extra1.resolve())]
