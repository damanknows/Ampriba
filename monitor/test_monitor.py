"""Tests for monitor.audit_logger, monitor.server, and monitor.static/index.html."""

from __future__ import annotations

import json
from pathlib import Path
from threading import Barrier, Thread

from fastapi.testclient import TestClient
import pytest
from starlette.websockets import WebSocketDisconnect

from monitor.audit_logger import AuditLogger
from monitor.server import Monitor
from security.kill_switch import KillSwitch
from shared.config import MONITOR_PORT
from shared.schemas import AuditEvent, BrowserAction, PolicyVerdict

MONITOR_ORIGIN = f"http://127.0.0.1:{MONITOR_PORT}"


def _make_event(
    step_num: int = 1,
    *,
    action_type: str = "click",
    reason: str = "Click Add to Cart button",
    risk_level: str = "safe",
    allowed: bool = True,
    rule_triggered: str = "none",
    message: str = "No policy rule triggered.",
    screenshot_path: str | None = "screenshots/step_1_a.png",
    tokens_used: int = 42,
) -> AuditEvent:
    return AuditEvent(
        timestamp="2026-11-29T12:00:00+00:00",
        step_num=step_num,
        url="http://localhost:8001/?q=paper",
        action=BrowserAction(
            action_type=action_type,  # type: ignore[arg-type]
            selector="#add-paper",
            reason=reason,
        ),
        verdict=PolicyVerdict(
            allowed=allowed,
            risk_level=risk_level,  # type: ignore[arg-type]
            rule_triggered=rule_triggered,
            message=message,
        ),
        screenshot_path=screenshot_path,
        tokens_used=tokens_used,
    )


def test_post_event_writes_logs_and_broadcasts_ws(tmp_path: Path) -> None:
    logs_dir = tmp_path / "logs"
    mon = Monitor(logs_dir=logs_dir, screenshots_dir=tmp_path / "screenshots")
    client = TestClient(mon.app)
    event = _make_event(
        step_num=1,
        risk_level="requires_approval",
        allowed=False,
        rule_triggered="irreversible_click",
        message="Human approval required before payment.",
        tokens_used=125,
    )

    with client.websocket_connect("/ws", headers={"Origin": MONITOR_ORIGIN}) as ws:
        initial_state = ws.receive_json()
        assert initial_state["type"] == "state"
        assert initial_state["state"] == "IDLE"

        resp = client.post("/api/event", json=event.model_dump())
        assert resp.status_code == 200
        assert resp.json()["total_tokens"] == 125

        ws_msg = ws.receive_json()
        assert ws_msg["type"] == "event"
        assert ws_msg["event"]["step_num"] == 1
        assert ws_msg["event"]["action"]["reason"] == "Click Add to Cart button"
        assert ws_msg["event"]["verdict"]["rule_triggered"] == "irreversible_click"
        assert ws_msg["total_tokens"] == 125

    jsonl_path = logs_dir / "audit.jsonl"
    trace_path = logs_dir / "trace.md"
    assert jsonl_path.exists()
    assert trace_path.exists()

    lines = jsonl_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["step_num"] == 1
    assert parsed["tokens_used"] == 125

    trace_text = trace_path.read_text(encoding="utf-8")
    assert "## Step 1" in trace_text
    assert event.timestamp in trace_text
    assert event.url in trace_text
    assert "click" in trace_text
    assert event.action.reason in trace_text
    assert "APPROVAL REQUIRED" in trace_text
    assert "irreversible_click" in trace_text
    assert event.verdict.message in trace_text
    assert str(event.screenshot_path) in trace_text
    assert "125" in trace_text


def test_websocket_replay_on_connect(tmp_path: Path) -> None:
    logs_dir = tmp_path / "logs"
    mon = Monitor(logs_dir=logs_dir, screenshots_dir=tmp_path / "screenshots")
    client = TestClient(mon.app)

    ev1 = _make_event(step_num=1, reason="Open login", tokens_used=10)
    ev2 = _make_event(step_num=2, reason="Search item", tokens_used=25)
    assert client.post("/api/event", json=ev1.model_dump()).status_code == 200
    assert client.post("/api/event", json=ev2.model_dump()).status_code == 200

    with client.websocket_connect("/ws", headers={"Origin": MONITOR_ORIGIN}) as ws:
        state_msg = ws.receive_json()
        assert state_msg["type"] == "state"
        assert state_msg["event_count"] == 2
        assert state_msg["total_tokens"] == 35

        replayed_1 = ws.receive_json()
        replayed_2 = ws.receive_json()
        assert replayed_1["type"] == "event"
        assert replayed_1["event"]["step_num"] == 1
        assert replayed_2["type"] == "event"
        assert replayed_2["event"]["step_num"] == 2


def test_kill_endpoint_calls_callback_once_and_requests_kill(tmp_path: Path) -> None:
    mon = Monitor(logs_dir=tmp_path / "logs", screenshots_dir=tmp_path / "screenshots")
    calls: list[str] = []
    ks = KillSwitch(max_budget=1000.0)

    def on_kill(reason: str = "manual") -> None:
        calls.append(reason)
        ks.trigger(reason)

    mon.register_kill_callback(on_kill)
    mon.set_state("RUNNING", "Demo active")
    client = TestClient(mon.app)

    with client.websocket_connect("/ws", headers={"Origin": MONITOR_ORIGIN}) as ws:
        first_state = ws.receive_json()
        assert first_state["state"] == "RUNNING"

        resp = client.post("/api/kill", headers={"Origin": MONITOR_ORIGIN})
        assert resp.status_code == 200
        body = resp.json()
        assert body["state"] == "KILL_REQUESTED"
        assert body["callback_invoked"] is True

        ws_state = ws.receive_json()
        assert ws_state["type"] == "state"
        assert ws_state["state"] == "KILL_REQUESTED"

        # Runner confirms halt -> KILLED
        mon.set_state("KILLED", "Kill switch triggered.")
        ws_killed = ws.receive_json()
        assert ws_killed["type"] == "state"
        assert ws_killed["state"] == "KILLED"

    assert len(calls) == 1
    assert ks.triggered is True
    assert client.get("/api/state").json()["state"] == "KILLED"


def test_kill_rejects_foreign_origin_without_calling_callback(tmp_path: Path) -> None:
    mon = Monitor(logs_dir=tmp_path / "logs", screenshots_dir=tmp_path / "screenshots")
    calls: list[int] = []
    mon.register_kill_callback(lambda: calls.append(1))
    mon.set_state("RUNNING", "Active")
    client = TestClient(mon.app)

    resp = client.post("/api/kill", headers={"Origin": "https://evil.example"})
    assert resp.status_code == 403
    assert calls == []
    assert client.get("/api/state").json()["state"] == "RUNNING"


def test_websocket_rejects_foreign_and_missing_origin(tmp_path: Path) -> None:
    mon = Monitor(logs_dir=tmp_path / "logs", screenshots_dir=tmp_path / "screenshots")
    client = TestClient(mon.app)

    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws", headers={"Origin": "http://evil.example"}):
            pass

    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws"):
            pass


def test_index_screenshots_and_audit_logger_thread_safety(tmp_path: Path) -> None:
    logs_dir = tmp_path / "logs"
    shots_dir = tmp_path / "screenshots"
    shots_dir.mkdir(parents=True, exist_ok=True)
    (shots_dir / "step_1_a.png").write_bytes(b"fake-png-bytes")

    seen: list[int] = []
    logger = AuditLogger(logs_dir=logs_dir, on_event=[lambda ev: seen.append(ev.step_num)])

    barrier = Barrier(4)

    def worker(idx: int) -> None:
        barrier.wait()
        logger(_make_event(step_num=idx, reason=f"Threaded step {idx}", tokens_used=5))

    threads = [Thread(target=worker, args=(i,)) for i in range(1, 5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert sorted(seen) == [1, 2, 3, 4]
    jsonl_lines = (logs_dir / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(jsonl_lines) == 4
    trace_text = (logs_dir / "trace.md").read_text(encoding="utf-8")
    for idx in range(1, 5):
        assert f"## Step {idx}" in trace_text

    mon = Monitor(logs_dir=logs_dir, screenshots_dir=shots_dir, audit_logger=logger)
    client = TestClient(mon.app)

    index_resp = client.get("/")
    assert index_resp.status_code == 200
    assert "KILL AGENT" in index_resp.text
    assert "DISCONNECTED: kill switch unreachable" in index_resp.text
    assert "Stop requested, finishing the current step" in index_resp.text
    assert "derived from activity" in index_resp.text
    assert "SAMPLE DATA" in index_resp.text
    assert "Not available yet" in index_resp.text
    assert "metric-state" in index_resp.text
    assert "innerHTML" not in index_resp.text
    assert "outerHTML" not in index_resp.text
    assert "insertAdjacentHTML" not in index_resp.text
    assert "cdn.tailwindcss.com" not in index_resp.text
    assert "fonts.googleapis.com" not in index_resp.text

    shot_resp = client.get("/screenshots/step_1_a.png")
    assert shot_resp.status_code == 200
    assert shot_resp.content == b"fake-png-bytes"


def test_state_includes_fresh_run_summary_on_awaiting_approval(tmp_path: Path) -> None:
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    mon = Monitor(logs_dir=logs_dir, screenshots_dir=tmp_path / "screenshots")
    client = TestClient(mon.app)

    assert client.get("/api/state").json()["run_summary"] is None

    mon.set_task_context(items=["Printer Paper"], delivery_address="42 Market Street, Pune")
    mon.publish_run_summary(
        {
            "status": "awaiting_approval",
            "chosen_supplier": "C",
            "prices_found": {"A": {"Printer Paper": 600.0}, "C": {"Printer Paper": 480.0}},
            "unsafe_suppliers": ["B"],
            "unsafe_reasons": {"B": "Sanitizer flagged content"},
        }
    )
    mon.set_state("AWAITING_APPROVAL", "Human approval required.")

    state_payload = client.get("/api/state").json()
    assert state_payload["state"] == "AWAITING_APPROVAL"
    summary = state_payload["run_summary"]
    assert summary["chosen_supplier"] == "C"
    assert summary["prices_found"]["C"]["Printer Paper"] == 480.0
    assert summary["items"] == ["Printer Paper"]
    assert summary["total"] == 480.0
    assert summary["delivery_address"] == "42 Market Street, Pune"

    with client.websocket_connect("/ws", headers={"Origin": MONITOR_ORIGIN}) as ws:
        ws_state = ws.receive_json()
        assert ws_state["type"] == "state"
        ws_summary = ws.receive_json()
        assert ws_summary["type"] == "run_summary"
        assert ws_summary["run_summary"]["chosen_supplier"] == "C"
        assert ws_summary["run_summary"]["total"] == 480.0
