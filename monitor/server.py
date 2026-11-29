"""FastAPI live monitor server with WebSocket event streaming and kill switch API."""

from __future__ import annotations

import asyncio
import inspect
import json
from pathlib import Path
from threading import Lock
import time
from typing import Any, Callable

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import uvicorn

from agent.browser import BrowserManager
from monitor.audit_logger import AuditLogger, DEFAULT_LOGS_DIR
from shared.config import MONITOR_PORT
from shared.schemas import AuditEvent

PROJECT_ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = Path(__file__).resolve().parent / "static"

VALID_STATES = frozenset(
    {
        "IDLE",
        "RUNNING",
        "KILL_REQUESTED",
        "AWAITING_APPROVAL",
        "HALTED",
        "KILLED",
        "ERROR",
    }
)


def _default_screenshots_dir() -> Path:
    """Resolve the screenshots directory matching agent.browser.BrowserManager's default."""
    param = inspect.signature(BrowserManager.__init__).parameters.get("screenshots_dir")
    raw_default = param.default if param is not None else "screenshots"
    path = Path(raw_default) if raw_default is not inspect.Parameter.empty else Path("screenshots")
    return path if path.is_absolute() else PROJECT_ROOT / path


def _normalize_origin(origin: str | None) -> str:
    if not origin:
        return ""
    return origin.strip().rstrip("/").lower()


def _screenshot_url(screenshot_path: str | None) -> str | None:
    if not screenshot_path:
        return None
    name = Path(screenshot_path.replace("\\", "/")).name
    if not name or name in {".", ".."}:
        return None
    return f"/screenshots/{name}"


class Monitor:
    """In-process FastAPI + WebSocket monitor server for live audit visibility and kill switch."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = MONITOR_PORT,
        audit_logger: AuditLogger | None = None,
        logs_dir: str | Path | None = None,
        screenshots_dir: str | Path | None = None,
    ) -> None:
        if host != "127.0.0.1":
            raise ValueError("Monitor must bind to 127.0.0.1 only.")
        self.host = host
        self.port = port
        self.logs_dir = Path(logs_dir) if logs_dir is not None else DEFAULT_LOGS_DIR
        self.audit_logger: AuditLogger = (
            audit_logger if audit_logger is not None else AuditLogger(logs_dir=self.logs_dir)
        )
        self.screenshots_dir = (
            Path(screenshots_dir) if screenshots_dir is not None else _default_screenshots_dir()
        )
        self.allowed_origins: frozenset[str] = frozenset(
            {
                f"http://127.0.0.1:{self.port}",
                f"http://localhost:{self.port}",
            }
        )

        self._lock = Lock()
        self._started_at: float = time.time()
        self._state: str = "IDLE"
        self._detail: str = ""
        self._events: list[AuditEvent] = []
        self._total_tokens: int = 0
        self._verdict_counts: dict[str, int] = {
            "safe": 0,
            "requires_approval": 0,
            "blocked": 0,
        }
        self._latest_screenshot: str | None = None
        self._kill_callback: Callable[..., Any] | None = None
        self._task_items: list[str] = []
        self._delivery_address: str | None = None
        self._published_summary: dict[str, Any] | None = None

        self._clients: set[WebSocket] = set()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._bg_tasks: set[asyncio.Task[None]] = set()
        self._server: uvicorn.Server | None = None

        self.app: FastAPI = create_app(self)

    @property
    def total_tokens(self) -> int:
        with self._lock:
            return self._total_tokens

    def is_allowed_origin(self, origin: str | None) -> bool:
        return _normalize_origin(origin) in self.allowed_origins

    def register_kill_callback(self, fn: Callable[..., Any]) -> None:
        """Register the callback invoked when POST /api/kill is called."""
        with self._lock:
            self._kill_callback = fn

    @staticmethod
    def _compute_total(prices_found: dict[str, Any], chosen_supplier: str | None) -> float | None:
        if not chosen_supplier or not isinstance(prices_found, dict):
            return None
        entry = prices_found.get(chosen_supplier)
        if isinstance(entry, (int, float)) and not isinstance(entry, bool):
            return float(entry)
        if isinstance(entry, dict) and entry:
            total = 0.0
            for val in entry.values():
                if not isinstance(val, (int, float)) or isinstance(val, bool):
                    return None
                total += float(val)
            return total
        return None

    def _build_run_summary_locked(self) -> dict[str, Any] | None:
        base: dict[str, Any] | None = dict(self._published_summary) if self._published_summary is not None else None
        if base is None and self._state in {"AWAITING_APPROVAL", "HALTED", "KILLED", "ERROR"}:
            result_file = self.logs_dir / "run_result.json"
            try:
                stat = result_file.stat()
                if stat.st_mtime >= self._started_at - 2.0:
                    data = json.loads(result_file.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        base = {
                            "chosen_supplier": data.get("chosen_supplier"),
                            "prices_found": data.get("prices_found") if isinstance(data.get("prices_found"), dict) else {},
                            "unsafe_suppliers": data.get("unsafe_suppliers") if isinstance(data.get("unsafe_suppliers"), list) else [],
                            "unsafe_reasons": data.get("unsafe_reasons") if isinstance(data.get("unsafe_reasons"), dict) else {},
                        }
            except Exception:
                base = None

        if base is None and not self._task_items and not self._delivery_address:
            return None

        summary = base or {
            "chosen_supplier": None,
            "prices_found": {},
            "unsafe_suppliers": [],
            "unsafe_reasons": {},
        }
        prices_found = summary.get("prices_found") if isinstance(summary.get("prices_found"), dict) else {}
        chosen = summary.get("chosen_supplier")
        items = summary.get("items") if isinstance(summary.get("items"), list) else list(self._task_items)
        delivery_address = summary.get("delivery_address") or self._delivery_address
        total = summary.get("total")
        if total is None:
            total = self._compute_total(prices_found, chosen)

        return {
            "chosen_supplier": chosen,
            "prices_found": prices_found,
            "unsafe_suppliers": summary.get("unsafe_suppliers") if isinstance(summary.get("unsafe_suppliers"), list) else [],
            "unsafe_reasons": summary.get("unsafe_reasons") if isinstance(summary.get("unsafe_reasons"), dict) else {},
            "items": items,
            "total": total,
            "delivery_address": delivery_address,
        }

    def _state_snapshot_locked(self) -> dict[str, Any]:
        return {
            "state": self._state,
            "detail": self._detail,
            "total_tokens": self._total_tokens,
            "event_count": len(self._events),
            "latest_screenshot": self._latest_screenshot,
            "verdict_counts": dict(self._verdict_counts),
            "run_summary": self._build_run_summary_locked(),
        }

    def set_task_context(
        self,
        *,
        items: list[str] | None = None,
        delivery_address: str | None = None,
    ) -> None:
        """Record initial task items and delivery address and broadcast run_summary."""
        with self._lock:
            self._task_items = list(items) if items else []
            self._delivery_address = delivery_address
            summary = self._build_run_summary_locked()
            loop = self._loop
        if summary is not None:
            self._schedule_broadcast({"type": "run_summary", "run_summary": summary}, loop)

    def publish_run_summary(
        self,
        result: dict[str, Any],
        *,
        items: list[str] | None = None,
        delivery_address: str | None = None,
    ) -> None:
        """Store real run summary from runner result + task and broadcast over /ws."""
        with self._lock:
            if items is not None:
                self._task_items = list(items)
            if delivery_address is not None:
                self._delivery_address = delivery_address
            prices_found = result.get("prices_found") if isinstance(result.get("prices_found"), dict) else {}
            chosen = result.get("chosen_supplier")
            self._published_summary = {
                "chosen_supplier": chosen,
                "prices_found": prices_found,
                "unsafe_suppliers": result.get("unsafe_suppliers") if isinstance(result.get("unsafe_suppliers"), list) else [],
                "unsafe_reasons": result.get("unsafe_reasons") if isinstance(result.get("unsafe_reasons"), dict) else {},
                "items": list(self._task_items),
                "total": self._compute_total(prices_found, chosen),
                "delivery_address": self._delivery_address,
            }
            summary = self._build_run_summary_locked()
            loop = self._loop
        if summary is not None:
            self._schedule_broadcast({"type": "run_summary", "run_summary": summary}, loop)

    def _state_message_locked(self) -> dict[str, Any]:
        snapshot = self._state_snapshot_locked()
        snapshot["type"] = "state"
        return snapshot

    def _event_message(self, event: AuditEvent, total_tokens: int | None = None) -> dict[str, Any]:
        return {
            "type": "event",
            "event": event.model_dump(),
            "screenshot_url": _screenshot_url(event.screenshot_path),
            "total_tokens": self._total_tokens if total_tokens is None else total_tokens,
        }

    def get_state_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return self._state_snapshot_locked()

    def _record_event(self, event: AuditEvent) -> tuple[dict[str, Any], asyncio.AbstractEventLoop | None]:
        if not isinstance(event, AuditEvent):
            event = AuditEvent.model_validate(event)
        with self._lock:
            self._events.append(event)
            self._total_tokens += max(0, int(event.tokens_used))
            risk = event.verdict.risk_level
            if risk in self._verdict_counts:
                self._verdict_counts[risk] += 1
            shot_url = _screenshot_url(event.screenshot_path)
            if shot_url is not None:
                self._latest_screenshot = shot_url
            payload = self._event_message(event, total_tokens=self._total_tokens)
            loop = self._loop
        return payload, loop

    def _record_state(self, state: str, detail: str = "") -> tuple[dict[str, Any], asyncio.AbstractEventLoop | None]:
        normalized = state.strip().upper()
        if normalized not in VALID_STATES:
            raise ValueError(f"Invalid monitor state: {state!r}")
        with self._lock:
            self._state = normalized
            self._detail = detail or ""
            payload = self._state_message_locked()
            loop = self._loop
        return payload, loop

    def _schedule_broadcast(
        self,
        payload: dict[str, Any],
        loop: asyncio.AbstractEventLoop | None,
    ) -> None:
        if loop is None or loop.is_closed():
            return
        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        if running_loop is loop:
            task = loop.create_task(self._broadcast(payload))
            self._bg_tasks.add(task)
            task.add_done_callback(self._bg_tasks.discard)
        else:
            asyncio.run_coroutine_threadsafe(self._broadcast(payload), loop)

    async def _broadcast(self, payload: dict[str, Any]) -> None:
        with self._lock:
            clients = list(self._clients)
        if not clients:
            return
        stale: list[WebSocket] = []
        for ws in clients:
            try:
                await ws.send_json(payload)
            except Exception:
                stale.append(ws)
        if stale:
            with self._lock:
                for ws in stale:
                    self._clients.discard(ws)

    def publish(self, event: AuditEvent) -> None:
        """Record an AuditEvent and broadcast it to connected WebSocket clients."""
        payload, loop = self._record_event(event)
        self._schedule_broadcast(payload, loop)

    async def apublish(self, event: AuditEvent) -> None:
        """Async helper that records an AuditEvent and awaits WebSocket broadcast."""
        payload, _ = self._record_event(event)
        await self._broadcast(payload)

    def set_state(self, state: str, detail: str = "") -> None:
        """Update the monitor run state and broadcast it to connected WebSocket clients."""
        payload, loop = self._record_state(state, detail)
        self._schedule_broadcast(payload, loop)

    async def aset_state(self, state: str, detail: str = "") -> None:
        """Async helper that updates the run state and awaits WebSocket broadcast."""
        payload, _ = self._record_state(state, detail)
        await self._broadcast(payload)

    async def invoke_kill(self) -> dict[str, Any]:
        """Invoke the registered kill callback (if any), then broadcast state KILLED."""
        with self._lock:
            cb = self._kill_callback

        invoked = False
        if cb is not None:
            invoked = True
            reason = "Killed via monitor UI"
            try:
                sig = inspect.signature(cb)
                positional = [
                    p
                    for p in sig.parameters.values()
                    if p.kind
                    in (
                        inspect.Parameter.POSITIONAL_ONLY,
                        inspect.Parameter.POSITIONAL_OR_KEYWORD,
                    )
                ]
                if (positional and positional[0].default is inspect.Parameter.empty) or any(
                    p.name == "reason" for p in positional
                ):
                    result = cb(reason)
                else:
                    result = cb()
            except (TypeError, ValueError):
                result = cb()

            if inspect.isawaitable(result):
                await result

        detail = "Stop requested, finishing the current step"
        await self.aset_state("KILL_REQUESTED", detail)
        return {
            "status": "ok",
            "state": "KILL_REQUESTED",
            "callback_invoked": invoked,
            "detail": detail,
        }

    async def serve(self) -> None:
        """Run uvicorn inside the caller's existing asyncio event loop."""
        self._loop = asyncio.get_running_loop()
        config = uvicorn.Config(
            self.app,
            host="127.0.0.1",
            port=self.port,
            log_level="warning",
            access_log=False,
        )
        self._server = uvicorn.Server(config)
        await self._server.serve()

    def stop(self) -> None:
        """Signal the running uvicorn server to exit gracefully."""
        if self._server is not None:
            self._server.should_exit = True


def create_app(monitor_instance: Monitor | None = None) -> FastAPI:
    """Build the FastAPI application wired to *monitor_instance*."""
    mon = monitor_instance if monitor_instance is not None else Monitor()
    application = FastAPI(title="Ampriba Live Monitor", docs_url=None, redoc_url=None)

    @application.get("/")
    async def get_index() -> FileResponse:
        return FileResponse(
            STATIC_DIR / "index.html",
            media_type="text/html",
            headers={"Cache-Control": "no-store"},
        )

    @application.get("/api/state")
    async def get_state() -> JSONResponse:
        return JSONResponse(mon.get_state_snapshot())

    @application.post("/api/event")
    async def post_event(event: AuditEvent) -> JSONResponse:
        already_subscribed = mon.publish in mon.audit_logger.on_event
        mon.audit_logger.emit(event)
        if not already_subscribed:
            await mon.apublish(event)
        else:
            # Ensure broadcast completes on the current loop before returning
            await asyncio.sleep(0)
        return JSONResponse(
            {
                "status": "ok",
                "step_num": event.step_num,
                "total_tokens": mon.total_tokens,
            }
        )

    @application.post("/api/kill")
    async def post_kill(request: Request) -> JSONResponse:
        origin = request.headers.get("origin")
        if origin is not None and not mon.is_allowed_origin(origin):
            return JSONResponse({"detail": "Forbidden origin."}, status_code=403)
        result = await mon.invoke_kill()
        return JSONResponse(result)

    @application.websocket("/ws")
    async def websocket_endpoint(websocket: WebSocket) -> None:
        origin = websocket.headers.get("origin")
        if not mon.is_allowed_origin(origin):
            await websocket.close(code=1008)
            return

        with mon._lock:
            if mon._loop is None or mon._loop.is_closed():
                mon._loop = asyncio.get_running_loop()

        await websocket.accept()
        try:
            with mon._lock:
                snapshot_state = mon._state_message_locked()
                snapshot_summary = snapshot_state.get("run_summary")
                snapshot_events = list(mon._events)

            await websocket.send_json(snapshot_state)
            if snapshot_summary is not None:
                await websocket.send_json({"type": "run_summary", "run_summary": snapshot_summary})
            for ev in snapshot_events:
                await websocket.send_json(mon._event_message(ev))

            while True:
                with mon._lock:
                    if len(mon._events) == len(snapshot_events):
                        mon._clients.add(websocket)
                        break
                    delta = list(mon._events[len(snapshot_events) :])
                for ev in delta:
                    await websocket.send_json(mon._event_message(ev))
                snapshot_events.extend(delta)

            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            pass
        finally:
            with mon._lock:
                mon._clients.discard(websocket)

    application.mount(
        "/screenshots",
        StaticFiles(directory=str(mon.screenshots_dir), check_dir=False),
        name="screenshots",
    )
    application.mount(
        "/static",
        StaticFiles(directory=str(STATIC_DIR), check_dir=False),
        name="static",
    )
    return application


monitor = Monitor()
app = monitor.app


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=MONITOR_PORT)
