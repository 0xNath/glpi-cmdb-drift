# AGENTS.md

Guidelines for coding agents working on `glpi-cmdb-drift`.

- Read `CLAUDE.md` for full runtime, security, and testing conventions.
- Target compatibility: GLPI `11.0.0`–`12.0.99`, PHP `>= 8.2`, license `GPL-3.0-or-later`.
- Never reference `Hooks::CSRF_COMPLIANT` unguarded (removed in GLPI 12).
- Never redeclare `$rightname` on `CommonDBTM` or `CommonGLPI` subclasses.
- Keep `setup.php` fail-open and protect all API tokens/secrets via `Hooks::SECURED_CONFIGS`.
- Keep all UI native to GLPI Tabler/Bootstrap and strictly CSP-compliant (`script-src 'self'`, `style-src 'self'`, zero inline `<script>`/`<style>`).
- Verify changes with `php -l`, `node --check plugin/public/js/cmdbdrift.js`, and all `plugin/tests/*_test.php`.
