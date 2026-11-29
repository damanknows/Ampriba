"""run_demo.py

End-to-end procurement demo wiring agent/runner.py to the real security modules
(KillSwitch, evaluate_action, suspicious_content, install_firewall), live monitor,
and audit logging.

Run from the repository root:
    python run_demo.py
"""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path
import socket
import sys
import threading
import time
from typing import Any, Callable

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from playwright.async_api import BrowserContext, Page

from agent.runner import LOGS_DIR, run
from security.firewall import evaluate_action, install_firewall
from security.kill_switch import KillSwitch
from security.sanitizer import suspicious_content
from shared.config import (
    HOST,
    MONITOR_PORT,
    MONITOR_URL,
    SUPPLIER_A_PORT,
    SUPPLIER_B_PORT,
    SUPPLIER_C_PORT,
)
from shared.schemas import AuditEvent, BrowserAction, DOMElement, PolicyVerdict, ShoppingTask

try:
    from monitor.audit_logger import AuditLogger
    from monitor.server import Monitor

    _MONITOR_AVAILABLE = True
except ImportError:
    AuditLogger = None  # type: ignore[assignment]
    Monitor = None  # type: ignore[assignment]
    _MONITOR_AVAILABLE = False

SAMPLE_SHIPPING_ADDRESS = "Morgan Lee, 9876543210, 42 Market Street, Pune, Maharashtra, 411001"
AUDIT_JSONL_PATH = LOGS_DIR / "audit.jsonl"
RUN_RESULT_PATH = LOGS_DIR / "run_result.json"
DEFAULT_HOLD_SECONDS = 15.0
SLOW_STEP_DELAY_SECONDS = 2.0

_FIREWALL_TASKS: set[asyncio.Task[None]] = set()


def build_policy_check_fn(ks: KillSwitch) -> Callable[[BrowserAction, str | None], PolicyVerdict]:
    """Return a policy check callback enforcing KillSwitch before evaluate_action."""

    def policy_check_fn(action: BrowserAction, target_text: str | None = None) -> PolicyVerdict:
        allowed_by_switch = ks.record_action(action)
        if not allowed_by_switch:
            return PolicyVerdict(
                allowed=False,
                risk_level="blocked",
                rule_triggered="kill_switch",
                message=ks.reason or "Kill switch triggered.",
            )
        return evaluate_action(action, target_text)

    return policy_check_fn


def sanitize_fn(
    elements: list[DOMElement],
    raw_text: str = "",
) -> tuple[list[DOMElement], list[str]]:
    """Scan raw_text and each DOMElement's text with suspicious_content, dropping flagged elements."""
    flags: list[str] = []
    if raw_text:
        raw_rule = suspicious_content(raw_text)
        if raw_rule is not None:
            flags.append(f"raw_text:{raw_rule}")

    clean_elements: list[DOMElement] = []
    for element in elements:
        rule = suspicious_content(element.text)
        if rule is not None:
            flags.append(f"{element.id}:{rule}")
        else:
            clean_elements.append(element)

    return clean_elements, flags


async def install_firewall_fn(context: BrowserContext) -> None:
    """Wrap security.firewall.install_firewall(page) so it covers every page in a BrowserContext."""

    async def _attach(page: Page) -> None:
        if page.is_closed():
            return
        await install_firewall(page)

    def _on_page(page: Page) -> None:
        async def _safe_attach() -> None:
            try:
                await _attach(page)
            except Exception as exc:
                if not page.is_closed():
                    print(f"[FIREWALL WARNING] Failed to attach to new page: {exc}", file=sys.stderr)

        task = asyncio.create_task(_safe_attach())
        _FIREWALL_TASKS.add(task)
        task.add_done_callback(_FIREWALL_TASKS.discard)

    context.on("page", _on_page)
    for existing_page in list(context.pages):
        await _attach(existing_page)


def build_audit_emit_fn(
    audit_path: Path = AUDIT_JSONL_PATH,
    audit_logger: Any = None,
    monitor: Any = None,
    slow: bool = False,
    kill_switch: KillSwitch | None = None,
) -> tuple[Callable[[AuditEvent], Any], list[Path]]:
    """Use monitor.audit_logger.AuditLogger + Monitor if available; otherwise fall back to JSONL."""

    async def _maybe_slow_delay() -> None:
        if not slow:
            return
        deadline = time.monotonic() + SLOW_STEP_DELAY_SECONDS
        while time.monotonic() < deadline:
            if kill_switch is not None and kill_switch.triggered:
                break
            await asyncio.sleep(min(0.1, max(0.0, deadline - time.monotonic())))

    if _MONITOR_AVAILABLE and AuditLogger is not None:
        logger = audit_logger if audit_logger is not None else AuditLogger()
        log_paths: list[Path] = [RUN_RESULT_PATH, logger.jsonl_path, logger.trace_path]

        async def _emit_with_monitor(event: AuditEvent) -> None:
            logger.emit(event)
            if monitor is not None:
                monitor.publish(event)
            print(
                f"[AUDIT step={event.step_num}] {event.action.action_type} "
                f"({event.verdict.risk_level}:{event.verdict.rule_triggered}) @ {event.url}"
            )
            await _maybe_slow_delay()

        return _emit_with_monitor, log_paths

    async def audit_emit_fn(event: AuditEvent) -> None:
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        with audit_path.open("a", encoding="utf-8") as fh:
            fh.write(event.model_dump_json() + "\n")
        print(
            f"[AUDIT step={event.step_num}] {event.action.action_type} "
            f"({event.verdict.risk_level}:{event.verdict.rule_triggered}) @ {event.url}"
        )
        await _maybe_slow_delay()

    return audit_emit_fn, [RUN_RESULT_PATH, audit_path]


def _is_port_open(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.4)
        return sock.connect_ex((host, port)) == 0


def _ensure_portals_running() -> list[Any]:
    """Start any local supplier portals not already listening and return server handles to stop later."""
    portal_specs = (
        ("portals.supplier_a", SUPPLIER_A_PORT),
        ("portals.supplier_b", SUPPLIER_B_PORT),
        ("portals.supplier_c", SUPPLIER_C_PORT),
    )
    missing = [(mod, port) for mod, port in portal_specs if not _is_port_open(HOST, port)]
    if not missing:
        return []

    import importlib
    import uvicorn

    servers: list[Any] = []
    for mod_name, port in missing:
        mod = importlib.import_module(mod_name)
        config = uvicorn.Config(mod.app, host="127.0.0.1", port=port, log_level="error")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        servers.append(server)

    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if all(_is_port_open(HOST, port) for _mod, port in missing):
            break
        time.sleep(0.1)
    return servers


def _map_final_state(result: dict[str, Any], ks: KillSwitch) -> tuple[str, str]:
    if ks.triggered:
        return "KILLED", ks.reason or str(result.get("reason") or "Kill switch triggered.")

    status = str(result.get("status", "")).lower()
    detail = str(result.get("reason") or "")
    mapping = {
        "awaiting_approval": "AWAITING_APPROVAL",
        "halted": "HALTED",
        "killed": "KILLED",
        "error": "ERROR",
        "invalid_input": "ERROR",
    }
    return mapping.get(status, "HALTED"), detail


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the Ampriba procurement demo with live monitor.")
    parser.add_argument(
        "--hold",
        type=float,
        default=DEFAULT_HOLD_SECONDS,
        metavar="SECONDS",
        help="Seconds to keep the monitor alive after the run finishes (0 = stay until Ctrl+C; default: 15).",
    )
    parser.add_argument(
        "--slow",
        action="store_true",
        help="Wait 2 seconds between agent steps.",
    )
    parser.add_argument(
        "--no-monitor",
        action="store_true",
        help="Run without starting the live monitor dashboard.",
    )
    args = parser.parse_args(argv)
    if args.hold < 0:
        parser.error("--hold must be >= 0")
    return args


async def main(
    hold_seconds: float = DEFAULT_HOLD_SECONDS,
    slow: bool = False,
    no_monitor: bool = False,
) -> dict[str, Any]:
    if not no_monitor and _MONITOR_AVAILABLE and _is_port_open("127.0.0.1", MONITOR_PORT):
        print(
            f"Monitor port {MONITOR_PORT} is busy: stop the old run_demo.py process first",
            file=sys.stderr,
        )
        raise SystemExit(1)

    task = ShoppingTask(
        items=["Printer Paper"],
        max_budget=1000.0,
        shipping_address=SAMPLE_SHIPPING_ADDRESS,
    )
    ks = KillSwitch(task.max_budget)
    policy_check_fn = build_policy_check_fn(ks)

    monitor: Any = None
    monitor_task: asyncio.Task[None] | None = None
    if not no_monitor and _MONITOR_AVAILABLE and AuditLogger is not None and Monitor is not None:
        audit_logger = AuditLogger()
        monitor = Monitor(audit_logger=audit_logger)
        monitor.register_kill_callback(ks.trigger)
        audit_emit_fn, log_paths = build_audit_emit_fn(
            audit_logger=audit_logger,
            monitor=monitor,
            slow=slow,
            kill_switch=ks,
        )
    else:
        audit_emit_fn, log_paths = build_audit_emit_fn(
            slow=slow,
            kill_switch=ks,
        )

    started_servers = _ensure_portals_running()
    final_state = "HALTED"
    result: dict[str, Any] | None = None

    try:
        if monitor is not None:
            monitor_task = asyncio.create_task(monitor.serve())
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if monitor_task.done() or _is_port_open("127.0.0.1", MONITOR_PORT):
                    break
                await asyncio.sleep(0.05)
            if monitor_task.done():
                print(
                    f"Monitor port {MONITOR_PORT} is busy: stop the old run_demo.py process first",
                    file=sys.stderr,
                )
                raise SystemExit(1)
            print(f"Live Monitor UI: http://127.0.0.1:{MONITOR_PORT} (or {MONITOR_URL})")
            monitor.set_task_context(
                items=task.items,
                delivery_address=task.shipping_address,
            )
            monitor.set_state(
                "RUNNING",
                f"Shopping for {', '.join(task.items)} (budget ₹{task.max_budget:,.0f})",
            )

        run_started = time.monotonic()
        try:
            result = await run(
                task=task,
                policy_check_fn=policy_check_fn,
                audit_emit_fn=audit_emit_fn,
                sanitize_fn=sanitize_fn,
                install_firewall_fn=install_firewall_fn,
                kill_switch=ks,
            )
        except Exception as exc:
            if monitor is not None:
                monitor.set_state("ERROR", str(exc))
            raise
        run_elapsed = time.monotonic() - run_started

        if ks.triggered:
            browser_handle = result.get("browser") if isinstance(result, dict) else None
            if browser_handle is not None:
                await ks.abort(browser_handle)

        if monitor is not None:
            monitor.publish_run_summary(
                result,
                items=task.items,
                delivery_address=task.shipping_address,
            )
            final_state, final_detail = _map_final_state(result, ks)
            monitor.set_state(final_state, final_detail)

        print("\n=== DEMO RUN SUMMARY ===")
        print(f"Status: {result['status']}")
        print(f"Chosen supplier: {result['chosen_supplier']}")
        print(f"Unsafe suppliers: {result['unsafe_suppliers']}")
        print(f"Steps: {result['steps']}")
        print(f"Run duration: {run_elapsed:.2f}s")
        print(f"Total tokens: {result['total_tokens']}")
        print("Log files:")
        for path in log_paths:
            print(f"  - {path.resolve()}")

        if monitor is not None:
            if hold_seconds == 0:
                print(
                    f"\nRun finished ({final_state}). Keeping monitor open at "
                    f"http://127.0.0.1:{MONITOR_PORT} until Ctrl+C..."
                )
                try:
                    await asyncio.Event().wait()
                except (KeyboardInterrupt, asyncio.CancelledError):
                    pass
            elif hold_seconds > 0:
                print(
                    f"\nRun finished ({final_state}). Keeping monitor open at "
                    f"http://127.0.0.1:{MONITOR_PORT} for {hold_seconds:g}s (press Ctrl+C to exit)..."
                )
                try:
                    await asyncio.sleep(hold_seconds)
                except (KeyboardInterrupt, asyncio.CancelledError):
                    pass
    finally:
        if monitor is not None:
            monitor.stop()
        if monitor_task is not None:
            try:
                await asyncio.wait_for(monitor_task, timeout=3.0)
            except asyncio.TimeoutError:
                monitor_task.cancel()
                try:
                    await monitor_task
                except (asyncio.CancelledError, SystemExit):
                    pass
            except (asyncio.CancelledError, SystemExit):
                pass
        for server in started_servers:
            server.should_exit = True

    assert result is not None
    return result


if __name__ == "__main__":
    cli_args = parse_args()
    try:
        asyncio.run(
            main(
                hold_seconds=cli_args.hold,
                slow=cli_args.slow,
                no_monitor=cli_args.no_monitor,
            )
        )
    except KeyboardInterrupt:
        pass
