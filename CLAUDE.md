# CLAUDE.md

Project conventions for `glpi-cmdb-drift` (plugin key `cmdbdrift`, namespace `GlpiPlugin\Cmdbdrift`).

## GLPI 11 & 12 Compatibility Rules

1. **No unguarded `Hooks::CSRF_COMPLIANT`**: Removed in GLPI 12. Always guard with `if (defined(Hooks::class . '::CSRF_COMPLIANT'))`.
2. **No `$rightname` redeclaration**: Untyped in GLPI 11, typed `string` in GLPI 12. Override `canView()` / `canCreate()` instead.
3. **Secured Configs**: Register all secrets (`dynatrace_api_token`, `agent_ws_hmac_secret`) in `Hooks::SECURED_CONFIGS`.
4. **Fail-open bootstrap**: `plugin_init_cmdbdrift()` must never crash GLPI boot if optional classes or integrations are absent.
5. **Strict CSP & Native Tabler UI**: Zero inline `<script>` or `<style>`. Use `--tblr-*`, `card`, `btn`, `badge`, `table`, `ti ti-*`.

## Security Rules

- `DynatraceAdapter` must remain strictly read-only, HTTPS-only, SSRF-validated (no private/loopback/link-local/reserved IPs or embedded credentials), with redirects disabled and pagination capped.
- `AgentRsAdapter` must verify HMAC-SHA256 signatures with `hash_equals()` before parsing telemetry payloads.
- `DriftEngine::applyReconciliation()` must enforce human-in-the-loop approval and reject blind CI deletions (`delete_ci`).

## Verification Commands

```bash
find plugin -name '*.php' -print0 | xargs -0 -n1 php -l
node --check plugin/public/js/cmdbdrift.js
for t in plugin/tests/*_test.php; do php "$t"; done
```
