# Security Model

## 1. Read-Only Discovery & SSRF Protection (`DynatraceAdapter`)

- **HTTPS-only**: Non-`https://` schemes (`http://`, `file://`, `gopher://`, etc.) are rejected.
- **No embedded credentials**: URLs containing `user:pass@` are rejected.
- **Private & Reserved IP Blocking**: Both IP literals and DNS-resolved addresses are checked with `FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE` (blocking RFC1918, `127.0.0.0/8`, `169.254.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`, `.localhost`, `.local`, `.internal`).
- **Redirects Disabled**: Live cURL calls set `CURLOPT_FOLLOWLOCATION => false` and `CURLOPT_PROTOCOLS => CURLPROTO_HTTPS`.
- **Pagination Cap**: Enforces a hard upper bound (`DynatraceAdapter::HARD_MAX_PAGES = 20`) to prevent API exhaustion or memory DoS.

## 2. Telemetry Integrity (`AgentRsAdapter`)

- **HMAC-SHA256 Verification**: Every `glpi-agent-rs` snapshot must carry a valid HMAC-SHA256 signature verified via constant-time `hash_equals()`.
- **Replay Protection**: Optional timestamp signing (`<timestamp>.<raw_payload>`) rejects payloads outside the configurable skew window (default ±300 seconds).

## 3. Secrets at Rest (`Hooks::SECURED_CONFIGS`)

- `dynatrace_api_token` and `agent_ws_hmac_secret` are declared in `Hooks::SECURED_CONFIGS` so GLPI encrypts them at rest using its built-in key management.
- Password inputs in `front/config.form.php` never echo stored secrets back to the browser.

## 4. Human-in-the-Loop (HITL) Safeguards (`DriftEngine`)

- **No Blind Auto-Delete**: `delete_ci` (or any delete action) is unconditionally rejected with a `\DomainException`.
- **Explicit Approval Required**: `applyReconciliation()` requires a named human approver (rejects empty/`system`/`auto`), `approved === true`, an action allowed for the finding type, and a non-empty `reason` for `ignore_with_reason`.

## 5. Strict Content Security Policy (CSP)

- Zero inline `<script>` or `<style>` tags and zero inline event handlers (`onclick`, `onchange`, etc.).
- All DOM and SVG rendering in `public/js/cmdbdrift.js` uses `textContent`, `createElement`, and `createElementNS`.
