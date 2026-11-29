"""Thread-safe, append-only audit logger writing JSONL and Markdown traces."""

from __future__ import annotations

from pathlib import Path
from threading import Lock
from typing import Any, Callable

from shared.schemas import AuditEvent

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOGS_DIR = PROJECT_ROOT / "logs"


def format_trace_section(event: AuditEvent) -> str:
    """Format a single AuditEvent as a readable Markdown section."""
    verdict_badge = {
        "safe": "SAFE",
        "requires_approval": "APPROVAL REQUIRED",
        "blocked": "BLOCKED",
    }.get(event.verdict.risk_level, event.verdict.risk_level.upper())

    action_details: list[str] = [f"`{event.action.action_type}`"]
    if event.action.url:
        action_details.append(f"url=`{event.action.url}`")
    if event.action.selector:
        action_details.append(f"selector=`{event.action.selector}`")
    if event.action.element_id is not None:
        action_details.append(f"element_id=`{event.action.element_id}`")

    lines = [
        f"## Step {event.step_num} — {verdict_badge}",
        "",
        f"- **Timestamp:** {event.timestamp}",
        f"- **URL:** {event.url or '(none)'}",
        f"- **Action:** {' '.join(action_details)}",
        f"- **Reason:** {event.action.reason}",
        (
            f"- **Policy Verdict:** {verdict_badge} "
            f"(allowed={event.verdict.allowed}, rule=`{event.verdict.rule_triggered}`): "
            f"{event.verdict.message}"
        ),
        f"- **Screenshot:** {event.screenshot_path or '(none)'}",
        f"- **Tokens Used:** {event.tokens_used}",
        "",
        "---",
        "",
    ]
    return "\n".join(lines)


class AuditLogger:
    """Append-only logger writing AuditEvent records to audit.jsonl and trace.md."""

    def __init__(
        self,
        logs_dir: str | Path = DEFAULT_LOGS_DIR,
        on_event: list[Callable[[AuditEvent], Any]] | None = None,
    ) -> None:
        self.logs_dir = Path(logs_dir)
        self.jsonl_path = self.logs_dir / "audit.jsonl"
        self.log_path = self.jsonl_path
        self.trace_path = self.logs_dir / "trace.md"
        self.on_event: list[Callable[[AuditEvent], Any]] = list(on_event) if on_event else []
        self._lock = Lock()

    def emit(self, event: AuditEvent) -> None:
        """Append one JSON line to audit.jsonl, one section to trace.md, and notify subscribers."""
        if not isinstance(event, AuditEvent):
            event = AuditEvent.model_validate(event)

        json_line = event.model_dump_json() + "\n"
        trace_section = format_trace_section(event)

        with self._lock:
            self.logs_dir.mkdir(parents=True, exist_ok=True)
            with self.jsonl_path.open("a", encoding="utf-8") as jsonl_fh:
                jsonl_fh.write(json_line)
                jsonl_fh.flush()
            with self.trace_path.open("a", encoding="utf-8") as trace_fh:
                trace_fh.write(trace_section)
                trace_fh.flush()
            subscribers = list(self.on_event)

        for callback in subscribers:
            callback(event)

    def __call__(self, event: AuditEvent) -> None:
        """Alias for emit(event) so AuditLogger can be passed as audit_emit_fn."""
        self.emit(event)
