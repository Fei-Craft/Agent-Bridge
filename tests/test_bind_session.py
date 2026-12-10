"""Tests for ``bind_session``: continuing an existing ACP conversation from Bridge."""

from __future__ import annotations

import sys
import types
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx2
import pytest

from agent_bridge import server
from agent_bridge.api import BridgeService
from agent_bridge.config import AgentConfig
from agent_bridge.hub import create_app
from agent_bridge.hub_client import HubClient
from agent_bridge.paths import state_path
from agent_bridge.persist import read_json
from agent_bridge.registry import NATIVE_SESSION_ID_MAX, NESTED_BIND_SESSION_ERROR, Registry

ECHO_AGENT = str(Path(__file__).resolve().with_name("echo_agent.py"))


def _make_work(tmp_path: Path) -> Path:
    work = tmp_path / "work"
    work.mkdir()
    return work


def _echo_worker(
    marker: Path,
    *,
    revivable: bool = True,
    resume: bool = False,
    known_sessions: str | None = None,
) -> AgentConfig:
    env: dict[str, str] = {"BRIDGE_ECHO_METHODS_MARKER": str(marker)}
    if resume:
        env["BRIDGE_ECHO_RESUME"] = "1"
    if known_sessions is not None:
        env["BRIDGE_ECHO_KNOWN_SESSIONS"] = known_sessions
    return AgentConfig(
        name="echo",
        protocol="acp",
        command=[sys.executable, ECHO_AGENT],
        env=env,
        revivable=revivable,
    )


@asynccontextmanager
async def _running(registry: Registry):
    await registry.start()
    try:
        yield registry
    finally:
        await registry.stop()


@pytest.mark.asyncio
async def test_bind_session_validation_rules(bridge_home, tmp_path):
    work = _make_work(tmp_path)
    file_path = tmp_path / "not-a-dir.txt"
    file_path.write_text("hi", encoding="utf-8")

    registry = Registry.create(bridge_home)
    registry.config.agents["nonrev-acp"] = AgentConfig(
        name="nonrev-acp", protocol="acp", command=["echo"], revivable=False
    )

    with pytest.raises(ValueError, match="unknown agent"):
        await registry.bind_session("no-such-worker", str(work), "conv-1")
    with pytest.raises(ValueError, match="protocol = 'acp'"):
        await registry.bind_session("antigravity", str(work), "conv-1")
    with pytest.raises(ValueError, match="protocol = 'acp'"):
        await registry.bind_session("codex", str(work), "conv-1")
    with pytest.raises(ValueError, match="revivable = true"):
        await registry.bind_session("nonrev-acp", str(work), "conv-1")

    with pytest.raises(ValueError, match="cwd is required"):
        await registry.bind_session("kimi", "", "conv-1")
    with pytest.raises(ValueError, match="absolute"):
        await registry.bind_session("kimi", "relative/dir", "conv-1")
    with pytest.raises(ValueError, match="does not exist"):
        await registry.bind_session("kimi", str(tmp_path / "missing"), "conv-1")
    with pytest.raises(ValueError, match="not a directory"):
        await registry.bind_session("kimi", str(file_path), "conv-1")

    with pytest.raises(ValueError, match="native_session_id is required"):
        await registry.bind_session("kimi", str(work), "   ")
    with pytest.raises(ValueError, match=f"at most {NATIVE_SESSION_ID_MAX}"):
        await registry.bind_session("kimi", str(work), "x" * (NATIVE_SESSION_ID_MAX + 1))
    for bad_id in ("has space", "has\ttab", "line\nbreak", "ctrl\x00char", "bidi\u202echar"):
        with pytest.raises(ValueError, match="whitespace or unprintable"):
            await registry.bind_session("kimi", str(work), bad_id)

    nested = Registry.create(bridge_home, runtime_context="worker")
    with pytest.raises(RuntimeError, match=NESTED_BIND_SESSION_ERROR):
        await nested.bind_session("kimi", str(work), "conv-1")
    nested_res = await BridgeService(nested).bind_session("kimi", str(work), "conv-1")
    assert nested_res["ok"] is False
    assert nested_res["error_type"] == "RuntimeError"


@pytest.mark.asyncio
async def test_bind_session_persists_without_spawning_worker(bridge_home, tmp_path):
    work = _make_work(tmp_path)
    marker = tmp_path / "methods.log"
    registry = Registry.create(bridge_home)
    registry.config.agents["echo"] = _echo_worker(marker, resume=True, known_sessions="conv-1")

    result = await registry.bind_session("echo", str(work), "  conv-1  ", title="  Feature A  ")
    assert result["agent"] == "echo"
    assert result["cwd"] == str(work.resolve())
    assert result["native_session_id"] == "conv-1"
    assert result["persisted"] is True
    assert not marker.exists()

    saved = read_json(state_path(bridge_home), None)
    assert saved is not None
    sid = result["session_id"]
    sessions_by_id = {row["session_id"]: row for row in saved["sessions"]}
    assert sessions_by_id[sid]["native_session_id"] == "conv-1"
    assert sessions_by_id[sid]["bound"] is True
    assert sessions_by_id[sid]["title"] == "Feature A"
    assert sessions_by_id[sid]["turns"] == 0

    reloaded = Registry.create(bridge_home)
    async with _running(reloaded):
        rows = {row["session_id"]: row for row in reloaded.list_sessions()}
        assert sid in rows
        assert rows[sid]["native_session_id"] == "conv-1"
        assert rows[sid]["proc_state"] == "idle_unloaded"


@pytest.mark.asyncio
async def test_bind_session_restores_via_resume_when_advertised(bridge_home, tmp_path):
    work = _make_work(tmp_path)
    marker = tmp_path / "methods.log"
    registry = Registry.create(bridge_home)
    registry.config.agents["echo"] = _echo_worker(marker, resume=True, known_sessions="conv-existing")
    registry.config.coordinator.mode = "auto"

    async with _running(registry):
        bound = await registry.bind_session("echo", str(work), "conv-existing", title="Existing")
        sid = bound["session_id"]

        d1 = await registry.dispatch_task(agent="echo", message="continue please", cwd=str(work), session_id=sid)
        w1 = await registry.wait_task(d1["task_id"], timeout_sec=15)
        assert w1["status"] == "completed"
        r1 = await registry.get_result(d1["task_id"])
        assert r1["result_text"] == "echo:continue please"
        assert registry.sessions[sid].native_session_id == "conv-existing"

        d2 = await registry.dispatch_task(agent="echo", message="second turn", cwd=str(work), session_id=sid)
        w2 = await registry.wait_task(d2["task_id"], timeout_sec=15)
        assert w2["status"] == "completed"
        r2 = await registry.get_result(d2["task_id"])
        assert r2["result_text"] == "echo:second turn"
        assert registry.sessions[sid].native_session_id == "conv-existing"
        listed = {row["session_id"]: row for row in registry.list_sessions()}
        assert listed[sid]["native_session_id"] == "conv-existing"

    calls = marker.read_text(encoding="utf-8").splitlines()
    assert calls == ["resume_session:conv-existing"]


@pytest.mark.asyncio
async def test_bind_session_restores_via_load_when_resume_not_advertised(bridge_home, tmp_path):
    work = _make_work(tmp_path)
    marker = tmp_path / "methods.log"
    registry = Registry.create(bridge_home)
    registry.config.agents["echo"] = _echo_worker(marker, resume=False, known_sessions="conv-load")
    registry.config.coordinator.mode = "auto"

    async with _running(registry):
        bound = await registry.bind_session("echo", str(work), "conv-load")
        dispatched = await registry.dispatch_task(
            agent="echo", message="via load", cwd=str(work), session_id=bound["session_id"]
        )
        waited = await registry.wait_task(dispatched["task_id"], timeout_sec=15)
        assert waited["status"] == "completed"
        res = await registry.get_result(dispatched["task_id"])
        assert res["result_text"] == "echo:via load"
        assert registry.sessions[bound["session_id"]].native_session_id == "conv-load"

    calls = marker.read_text(encoding="utf-8").splitlines()
    assert calls == ["load_session:conv-load"]


@pytest.mark.asyncio
async def test_bind_session_unknown_native_id_fails_without_new_session(bridge_home, tmp_path):
    work = _make_work(tmp_path)
    marker = tmp_path / "methods.log"
    registry = Registry.create(bridge_home)
    registry.config.agents["echo"] = _echo_worker(marker, resume=True, known_sessions="conv-known")
    registry.config.coordinator.mode = "auto"

    async with _running(registry):
        bound = await registry.bind_session("echo", str(work), "conv-missing")
        sid = bound["session_id"]
        dispatched = await registry.dispatch_task(
            agent="echo", message="should fail", cwd=str(work), session_id=sid
        )
        waited = await registry.wait_task(dispatched["task_id"], timeout_sec=15)
        assert waited["status"] == "failed"
        res = await registry.get_result(dispatched["task_id"])
        assert res["failure"]["category"] == "session_restore_failed"
        assert res["failure"]["prompt_may_have_been_sent"] is False
        assert "resource not found" in (res["error"] or "").lower()
        assert "omit session_id" in res["hint"]
        assert registry.sessions[sid].native_session_id == "conv-missing"

    assert not marker.exists()


@pytest.mark.asyncio
async def test_bind_session_refuses_fallback_when_revivable_turned_off_after_bind(bridge_home, tmp_path):
    work = _make_work(tmp_path)
    marker = tmp_path / "methods.log"
    registry = Registry.create(bridge_home)
    registry.config.agents["echo"] = _echo_worker(marker, revivable=True, resume=True)
    registry.config.coordinator.mode = "auto"

    async with _running(registry):
        bound = await registry.bind_session("echo", str(work), "conv-1")
        registry.config.agents["echo"].revivable = False
        dispatched = await registry.dispatch_task(
            agent="echo", message="should fail", cwd=str(work), session_id=bound["session_id"]
        )
        waited = await registry.wait_task(dispatched["task_id"], timeout_sec=15)
        assert waited["status"] == "failed"
        res = await registry.get_result(dispatched["task_id"])
        assert res["failure"]["category"] == "session_restore_failed"

    assert not marker.exists()


@pytest.mark.asyncio
async def test_hub_bind_session_roundtrip_and_worker_rejection(bridge_home, tmp_path, monkeypatch):
    work = _make_work(tmp_path)
    marker = tmp_path / "methods.log"
    registry = Registry.create(bridge_home)
    registry.config.agents["echo"] = _echo_worker(marker, resume=True, known_sessions="conv-hub")
    app = create_app(registry, token="admin-secret", url="http://127.0.0.1:0")
    original_client = httpx2.AsyncClient

    async with app.router.lifespan_context(app):
        transport = httpx2.ASGITransport(app=app)
        monkeypatch.setattr(
            httpx2,
            "AsyncClient",
            lambda **kwargs: original_client(transport=transport, **kwargs),
        )
        hub_client = HubClient("http://hub.local", "admin-secret")
        bound = await hub_client.bind_session(
            agent="echo", cwd=str(work), native_session_id="conv-hub", title="Hub bind"
        )
        assert bound["ok"] is True
        assert bound["native_session_id"] == "conv-hub"

        async with original_client(transport=transport, base_url="http://hub.local") as http:
            worker_token = registry.worker_tokens.issue("sess-worker")
            registry.worker_tokens.active.add("sess-worker")
            denied = await http.post(
                "/v1/sessions",
                json={"agent": "echo", "cwd": str(work), "native_session_id": "conv-hub"},
                headers={"Authorization": f"Bearer {worker_token}"},
            )
            assert denied.status_code == 403

            ctx = types.SimpleNamespace(
                request_context=types.SimpleNamespace(lifespan_context=hub_client)
            )
            via_mcp = await server.bind_session(
                ctx, agent="echo", cwd=str(work), native_session_id="conv-hub-2"
            )
            assert via_mcp["ok"] is True
            assert via_mcp["native_session_id"] == "conv-hub-2"

            bad_req = await http.post(
                "/v1/sessions",
                json={"agent": "echo", "cwd": str(work), "native_session_id": "bad id"},
                headers={"Authorization": "Bearer admin-secret"},
            )
            assert bad_req.status_code == 400
            bad_payload: dict[str, Any] = bad_req.json()
            assert bad_payload["ok"] is False
