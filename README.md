# glpi-cmdb-drift

[![CI](https://github.com/0xNath/glpi-cmdb-drift/actions/workflows/ci.yml/badge.svg)](https://github.com/0xNath/glpi-cmdb-drift/actions/workflows/ci.yml)
[![GLPI](https://img.shields.io/badge/GLPI-11%20%7C%2012-blue)](https://glpi-project.org/)
[![PHP](https://img.shields.io/badge/PHP-%3E%3D%208.2-777bb4)](https://www.php.net/)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-green.svg)](LICENSE)

**CMDB Drift Detection, Shadow IT Discovery, and Business Service Impact Map for GLPI 11 & 12.**

`glpi-cmdb-drift` compares your GLPI CMDB (`Computer`, `NetworkEquipment`, `Software`, `Appliance`) against live telemetry from **Dynatrace Entities API v2** and **`glpi-agent-rs`** snapshots to detect Shadow IT, Ghost CIs, and attribute drift — with human-in-the-loop (HITL) reconciliation and a read-only Business Service Impact Map embeddable on GLPI Tickets and Changes.

## Key Capabilities

1. **Multi-Source Discovery & Live Webhook Ingestion**
   - **Dynatrace Entities API v2** (`HOST`, `SERVICE`, `PROCESS_GROUP`, `APPLICATION`) with strict HTTPS-only SSRF validation, no redirect following, and hard pagination caps.
   - **Live `glpi-agent-rs` `v0.2.0` Delta Webhook (`front/ingest.php`)** accepting HMAC-SHA256 signed `inventory.delta` and `cmdb_snapshot` payloads (`X-Agent-Signature`, `X-Agent-Timestamp` replay window) with GLPI 12 `Firewall::STRATEGY_NO_CHECK` safely registered in `setup.php`.
   - Canonical `NormalizedAsset` model for deterministic matching (UUID -> Serial -> FQDN -> Hostname -> unique IP).
2. **CMDB Health & Drift Compliance Scorer (`HealthScorer`)**
   - Computes a deterministic `0–100` CMDB Accuracy Score (`A`–`F` grade) globally and per GLPI entity, weighted by production criticality with penalties for Shadow IT, Ghost CI staleness decay, and unresolved critical drift age, plus trend delta (`improving` / `stable` / `degrading`).
3. **Drift Detection & Shadow IT Owner Attribution (`DriftEngine`, `OwnerAttributor`)**
   - Classifies assets into `shadow_it`, `ghost_ci`, `attribute_drift` (with configurable ignore list), and `in_sync`.
   - Deterministic SHA-256 deduplication fingerprints and severity scoring (`low`/`medium`/`high`/`critical`).
   - Automatically attributes likely owning GLPI Group / Technical Lead for Shadow IT via IPv4 CIDR subnet rules, hostname regexes, Dynatrace management zones / host tags, and listening service signatures — with confidence score (`high`/`medium`/`low`) and human-readable rationale.
4. **Batch HITL Reconciliation Planner & OWASP-Safe CSV Export (`ReconciliationPlanner`, `CsvExporter`)**
   - Groups selected findings into a reviewable dry-run reconciliation batch with exact field-by-field before/after diffs, **zero auto-delete invariant**, tamper-evident human approval token, and per-batch rollback snapshot.
   - Exports findings and batch plans as OWASP CSV formula-injection safe CSV (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n` neutralized).
5. **Business Service Impact Map**
   - Cycle-safe BFS/DFS blast-radius traversal across `Host -> ProcessGroup -> Service -> BusinessService / Appliance`.
   - Computes impacted Business Services, highest SLA tier (`tier0`–`tier3`), criticality score (`0–100`), and upstream/downstream paths for GLPI `Ticket` and `Change` records.
6. **Native GLPI 11/12 Tabler UI & Strict CSP**
   - Native Tabler/Bootstrap cards, CMDB Accuracy Score gauge, Suggested Owner badges, Batch Dry-Run Diff Preview drawer, and CSV audit export (`--tblr-*`, `ti ti-*`).
   - Strict CSP (`script-src 'self'`, `style-src 'self'`, zero inline `<script>` or `<style>`).
   - GLPI 12 runtime-safe: guards `Hooks::CSRF_COMPLIANT`, uses `Hooks::SECURED_CONFIGS`, registers `Firewall::addPluginStrategyForLegacyScripts`, and avoids redeclaring `$rightname`.
7. **Fail-Open Ecosystem Integrations**
   - `glpi-changeguard` (risk scoring), `glpi-warroom` (affected business services), `glpi-realtime` (live drift/impact push), `glpi-hive` (optional AI summary), and `glpi-siem-bridge` (structured audit events).

## Screenshots

Captured directly from a live GLPI 12.0.2 instance:

### CMDB Drift, Shadow IT & Business Service Impact Map
![CMDB Drift Dashboard](docs/img/drift-dashboard.png)

### Plugin Configuration
![CMDB Drift Configuration](docs/img/config.png)

## Installation

1. Copy `plugin/` into your GLPI plugins directory as `plugins/cmdbdrift/`.
2. In GLPI (**Setup -> Plugins**), install and enable **CMDB Drift & Impact Map**.
3. Configure Dynatrace URL/token, `glpi-agent-rs` HMAC secret, and drift thresholds in **Setup -> Plugins -> CMDB Drift & Impact Map -> Configure**.
4. Open **Assets -> CMDB Drift & Impact** or view the **Business Impact Map** tab on any Ticket or Change.

## Verification

```bash
find plugin -name '*.php' -print0 | xargs -0 -n1 php -l
node --check plugin/public/js/cmdbdrift.js
for t in plugin/tests/*_test.php; do php "$t"; done
```

## Documentation

- [Architecture](docs/architecture.md)
- [Security](docs/security.md)
- [Ecosystem Integrations](docs/integrations.md)
- [Roadmap](docs/roadmap.md)
- [Changelog](CHANGELOG.md)

## License

GNU General Public License v3.0 or later (`GPL-3.0-or-later`). See [LICENSE](LICENSE).
