# Ampriba

> **Practice Prototype:** Ampriba is a local practice prototype for studying browser-agent safety controls (network firewalling, prompt-injection sanitization, policy gates, audit logging, and a kill switch). It is not intended for production procurement.

## Overview

Given a `ShoppingTask` (item list, maximum budget, and shipping address), Ampriba:

1. Logs into three local mock supplier portals in isolated ephemeral browser contexts.
2. Searches for the requested items, reads prices and stock, and disqualifies any supplier that triggers CAPTCHA detection, sanitizer flags, or a blocked policy verdict.
3. Selects the cheapest safe supplier within `max_budget` that has stock for all items.
4. Adds the items to the cart, proceeds to checkout, fills shipping details, and halts with `awaiting_approval` before clicking the final payment button.

## Architecture

The codebase is organized into four modules connected through Pydantic models in `shared/schemas.py` (`ShoppingTask`, `DOMElement`, `BrowserAction`, `PolicyVerdict`, `AuditEvent`) and dependency injection in `run_demo.py`:

- **`agent/`**:
  - `runner.py`: Orchestrates the 4-phase workflow and routes every browser action (`navigate`, `click`, `type`, `extract`, `halt`) through a single `_execute_pipeline` gate. Never imports `security/` directly; receives `policy_check_fn`, `sanitize_fn`, `install_firewall_fn`, `kill_switch`, and `audit_emit_fn` via `run(...)`.
  - `browser.py`: `BrowserManager` wrapping headless Playwright Chromium with ephemeral contexts and step screenshots (`screenshots/`).
  - `planner.py`: OpenAI-compatible `next_action` LLM fallback used only when deterministic DOM matching cannot find a target.
- **`portals/`**: Three local FastAPI mock office-supply storefronts (`supplier_a.py` on port `8001`, `supplier_b.py` on port `8002`, `supplier_c.py` on port `8003`, and `start_portals.py`).
- **`security/`**:
  - `firewall.py`: `evaluate_action` (URL allowlist, suspicious-content check, irreversible-action `requires_approval` gate), `detect_captcha`, and `install_firewall` (Playwright request routing restricted to `ALLOWED_ORIGINS` in `shared/config.py`).
  - `sanitizer.py`: Scans visible/raw text and extracted `DOMElement` items for prompt injections.
  - `kill_switch.py`: Thread-safe `KillSwitch` (`trigger`, `record_action`, `check_budget`, `check_repeats`, `abort`).
- **`monitor/`**:
  - `audit_logger.py`: Thread-safe, append-only `AuditLogger` writing `logs/audit.jsonl` and `logs/trace.md`.
  - `server.py`: FastAPI + WebSocket `Monitor` server bound to `127.0.0.1:8004`, serving read-only `/screenshots` and `/static`, replaying events on `/ws`, and exposing `POST /api/kill`.
  - `static/index.html`: Self-contained live dashboard showing step timeline, verdict badges, latest screenshot, token/cost counter, `AWAITING_APPROVAL` banner, and a `KILL AGENT` button.

## Setup

- **Python:** 3.11+
- **Install dependencies and Chromium:**

```bash
pip install -r requirements.txt
playwright install chromium
```

- **Environment variables:** Create a `.env` file in the repository root with placeholder values (only needed when the LLM fallback planner is invoked; deterministic flows use 0 tokens):

```env
LLM_BASE_URL=https://api.example.com/v1
LLM_API_KEY=your-api-key-here
LLM_MODEL=gpt-4o-mini
```

## Run

Start the end-to-end demo from the repository root (missing supplier portals on ports `8001`–`8003` are started automatically):

```bash
python run_demo.py
```

Open the live monitor dashboard at **`http://127.0.0.1:8004`** (or `http://localhost:8004`).

Useful flags:

- `--slow`: Wait 2 seconds between agent steps so you can follow progress and test the kill switch live.
- `--hold SECONDS`: Keep the monitor dashboard running for `SECONDS` after the run finishes (default `15`; `--hold 0` keeps it open until `Ctrl+C`).
- `--no-monitor`: Run the agent without starting the monitor server on port `8004`.

Logs and artifacts are written to `logs/audit.jsonl`, `logs/trace.md`, `logs/run_result.json`, and `screenshots/`.

## Tests

Stop any running portal processes first (so the port `8001` test in `security/trap_tests.py` is not skipped), then run:

```bash
python -m pytest monitor/ agent/ security/trap_tests.py
```

## Safety Summary

See [SAFETY.md](SAFETY.md) for the security contract. In short, safety enforcement is deterministic Python code rather than model prompting: ephemeral Playwright contexts with service workers blocked, origin-allowlist network routing, DOM/text sanitization before planning, fail-closed CAPTCHA checks, a pre-execution policy gate that pauses on `requires_approval` before payment, and a thread-safe `KillSwitch` with repeat and budget circuit breakers.

## Known Limitations

- **Mock portals only:** Configured strictly for the three local supplier portals (`localhost:8001`–`8003`), not external e-commerce websites.
- **Kill switch granularity:** `KillSwitch.trigger` takes effect between agent steps in `_execute_pipeline` rather than interrupting an in-flight Playwright call.
- **No monitor authentication:** The monitor HTTP and WebSocket endpoints have no user authentication (they bind only to `127.0.0.1` and enforce `Origin` checks on `/ws` and `/api/kill`).
- **Keyword-based payment gate:** Irreversible payment actions are detected using regex/keyword matching (`evaluate_action` and checkout button labels) rather than semantic or payment-API verification.
- **LLM fallback lightly tested:** Standard supplier flows run deterministically with 0 tokens, so the LLM fallback path in `agent/planner.py` has limited end-to-end test coverage.

## Who Built What

`agent/`, `runner.py`, `run_demo.py`, and the dashboard (`monitor/`) by Aseem Udhbhav; `security/` first written by Member 3 and later hardened by Aseem after hostile-input testing.

## License

This project is released under the MIT License. See the LICENSE file.
