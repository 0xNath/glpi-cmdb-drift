# Changelog

All notable changes to `glpi-cmdb-drift` are documented in this file.

## [0.1.0] - 2026-12-04

### Added
- Initial release of `glpi-cmdb-drift` for GLPI `11.0.0`–`12.0.99` and PHP `>= 8.2`.
- Multi-source discovery & normalization (`SourceAdapter`, `DynatraceAdapter`, `AgentRsAdapter`, `NormalizedAsset`).
- Strict SSRF validation and pagination cap for read-only Dynatrace Entities API v2 adapter.
- Constant-time HMAC-SHA256 verification and replay-window check for `glpi-agent-rs` telemetry snapshots.
- Drift & Shadow IT detection engine (`DriftEngine`, `DriftFinding`) classifying `shadow_it`, `ghost_ci`, `attribute_drift` (with configurable ignore list), and `in_sync`.
- Human-in-the-loop (HITL) reconciliation safeguards with explicit approval and prohibition on blind CI deletion.
- Cycle-safe Business Service Impact Map (`ImpactGraph`, `ImpactAnalyzer`) for GLPI Tickets and Changes.
- Fail-open ecosystem bridge (`EcosystemBridge`) for `glpi-changeguard`, `glpi-warroom`, `glpi-realtime`, `glpi-hive`, and `glpi-siem-bridge`.
- Native GLPI Tabler UI (`front/drift.php`, `front/config.form.php`, `src/ImpactTab.php`) with strict CSP external CSS/JS (`public/css/cmdbdrift.css`, `public/js/cmdbdrift.js`).
- Unit test suite (`plugin/tests/*_test.php`) including GLPI 12 bootstrap regression test and GitHub Actions CI workflow (PHP 8.2, 8.3, 8.4).
