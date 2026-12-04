# Changelog

All notable changes to `glpi-cmdb-drift` are documented in this file.

## [0.2.0] - 2026-12-04

### Added
- **CMDB Health & Drift Compliance Scorer (`src/HealthScorer.php`)**: deterministic `0–100` CMDB Accuracy Score (`A`–`F` grade) per GLPI entity and globally, weighted by production criticality with penalties for Shadow IT, Ghost CI decay, and unresolved critical drift age, plus `improving` / `stable` / `degrading` trend delta.
- **Shadow IT Owner Attribution Heuristics (`src/OwnerAttributor.php`)**: suggests likely owning GLPI Group and Technical Lead using IPv4 CIDR subnet mapping, hostname regex rules, Dynatrace management zone / host tags, and listening service signatures with confidence scoring (`high` / `medium` / `low`) and human-readable rationale.
- **Batch HITL Reconciliation Planner (`src/ReconciliationPlanner.php`)**: groups selected findings into a reviewable dry-run reconciliation batch with exact field-by-field before/after diffs, strict zero auto-delete invariant, tamper-evident human approval token, and rollback snapshot generation.
- **OWASP-Safe CSV Audit Exporter (`src/CsvExporter.php`)**: neutralizes spreadsheet formula-injection triggers (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`) for findings and batch reconciliation plans.
- **Live `glpi-agent-rs` `v0.2.0` Delta Webhook (`front/ingest.php`, `src/IngestHandler.php`)**: accepts HMAC-SHA256 signed `inventory.delta` and `cmdb_snapshot` payloads (`X-Agent-Signature`, `X-Agent-Timestamp` replay window) with GLPI 12 `Firewall::addPluginStrategyForLegacyScripts('cmdbdrift', '#^/front/ingest\.php$#', Firewall::STRATEGY_NO_CHECK)` safely registered in `setup.php`.
- **Enhanced Native Tabler Dashboard (`front/drift.php`, `public/css/cmdbdrift.css`, `public/js/cmdbdrift.js`)**: CMDB Accuracy Score gauge card, Suggested Owner badges on Shadow IT rows, Batch Dry-Run Diff Preview drawer, and CSV audit export link — strict CSP with zero inline scripts/styles.
- **Unit Tests**: added `health_scorer_test.php`, `owner_attributor_test.php`, `reconciliation_planner_test.php`, `csv_exporter_test.php`, and extended `glpi12_bootstrap_test.php` and `adapters_test.php`.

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
