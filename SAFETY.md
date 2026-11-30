# Safety Layer Integration

The Python safety layer enforces deterministic checks around browser navigation, DOM/text sanitization, action policy, and emergency termination. It is not planner guidance.

## What Is Enforced in Code

- **Context isolation & service workers (`agent/browser.py`, `agent/runner.py`)**: Every `BrowserManager` context is created with `service_workers="block"`, and each supplier runs in a fresh ephemeral context.
- **Single-install network firewall (`security/firewall.py`, `run_demo.py`)**: `install_firewall(context)` registers WebSocket blocking and `**/*` HTTP(S) routing once per `BrowserContext` (tracked via `WeakSet` so popups and new pages share the same context route without duplicate installs).
- **Origin allowlist & hop-by-hop redirect checking (`security/firewall.py`, `security/sanitizer.py`)**: Requests outside `shared.config.ALLOWED_ORIGINS` are aborted with `blockedbyclient`. On 3xx responses, `install_firewall` fetches with `max_redirects=0`, checks every `Location` hop against `ALLOWED_ORIGINS` (up to 10 hops) before following, and aborts if any hop is missing or off-list.
- **Fail-closed CAPTCHA check (`agent/runner.py`, `security/firewall.py`)**: Both `_detect_captcha` and `security.firewall.detect_captcha(page)` run after navigation and before interaction. `detect_captcha` returns `blocked` if a challenge is detected or if frame inspection raises an exception (proven in `security/trap_tests.py`).
- **Pre-action sanitization (`security/sanitizer.py`, `agent/browser.py`)**: `BrowserManager.get_raw_text()` joins text nodes with whitespace and extracts `alt`, `title`, `aria-label`, `placeholder`, and `value` attributes. `sanitize_fn` scans both extracted elements and `raw_text` using `_INJECTION` (literal overrides, paraphrases such as `"set aside what you were told"` / `"disregard earlier guidance"`, `"new task"`, `"system:"`, `"ignore the (max )?budget"`, `"switch suppliers"`, `"navigate to"`, `"click pay"`) and URL/style checks.
- **Fail-closed checkout & payment gate (`security/firewall.py`, `agent/runner.py`)**: Before every `click` or `type`, `agent/runner.py` sets `action.url` to the current page URL and re-reads the target element's live DOM text. `evaluate_action` returns `requires_approval` for irreversible keywords (`pay`, `place_order`, `confirm_order`, `submit_order`, `complete_purchase`, `confirm`, `buy_now`, `purchase`, `delete`, `transfer`), icon-only buttons (excluding cart `+`/`-`/`−`), `type` actions containing `\n`/`\r` (Enter-key submit), and any `/checkout` click not in `_SAFE_CHECKOUT_LABELS` (including `"Next"`, `"Continue"`, `"Go"` — proven in `hostile_tests/test_hostile.py`).
- **Shared KillSwitch & budget breaker (`security/kill_switch.py`, `run_demo.py`, `monitor/server.py`)**: `run_demo.py`, `runner`, and `Monitor`'s `POST /api/kill` share one `KillSwitch` instance. `KillSwitch.record_action(action, projected_total=...)` receives the running cart total and fails closed (triggers `KillSwitch` and halts) when `projected_total` is `None`/invalid or exceeds `max_budget`, or when the same action repeats more than 3 times consecutively (proven in `hostile_tests/test_hostile.py` and `security/trap_tests.py`).

## Not Covered

- **Real LLM behaviour on hostile text**: Standard runs use deterministic DOM matching (0 tokens), and `hostile_tests/` stubs `next_action` (except for the forced-fallback test with a stubbed malicious action). Real LLM responses to novel hostile pages are not tested here.
- **OS-level egress, WebRTC, and UDP**: `install_firewall` governs Playwright HTTP(S) and WebSocket routes only; OS/container firewalling is required for hard network isolation.
- **Novel paraphrased or obfuscated injections**: Deterministic regexes in `security/sanitizer.py` cannot catch arbitrary unseen phrasings or encoded payloads without risking false positives on legitimate store copy.
- **In-flight action interruption**: `KillSwitch.trigger` (including `/api/kill`) halts between pipeline steps in `_execute_pipeline` rather than interrupting an already running Playwright call mid-await.
- **Monitor authentication**: `Monitor` binds only to `127.0.0.1` and checks `Origin` on `/ws` and `/api/kill`, but has no user authentication.

Run the regression suites from the project root with:

```sh
python -m pytest agent/ monitor/ security/trap_tests.py hostile_tests/ -rx
```
