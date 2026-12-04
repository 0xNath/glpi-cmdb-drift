# glpi-cmdb-drift

[![CI](https://github.com/0xNath/glpi-cmdb-drift/actions/workflows/ci.yml/badge.svg)](https://github.com/0xNath/glpi-cmdb-drift/actions/workflows/ci.yml)
[![GLPI](https://img.shields.io/badge/GLPI-11%20%7C%2012-blue)](https://glpi-project.org/)
[![PHP](https://img.shields.io/badge/PHP-%3E%3D%208.2-777bb4)](https://www.php.net/)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-green.svg)](LICENSE)

**CMDB Drift Detection, Shadow IT Discovery, and Business Service Impact Map for GLPI 11 & 12.**

`glpi-cmdb-drift` compares your GLPI CMDB (`Computer`, `NetworkEquipment`, `Software`, `Appliance`) against live telemetry from **Dynatrace Entities API v2** and **`glpi-agent-rs`** snapshots to detect Shadow IT, Ghost CIs, and attribute drift — with human-in-the-loop (HITL) reconciliation and a read-only Business Service Impact Map embeddable on GLPI Tickets and Changes.

## Key Capabilities

1. **Multi-Source Discovery & Normalization**
   - **Dynatrace Entities API v2** (`HOST`, `SERVICE`, `PROCESS_GROUP`, `APPLICATION`) with strict HTTPS-only SSRF validation, no redirect following, and hard pagination caps.
   - **`glpi-agent-rs` Telemetry Snapshots** verified with constant-time HMAC-SHA256 signatures and replay-window validation.
   - Canonical `NormalizedAsset` model for deterministic matching (UUID -> Serial -> FQDN -> Hostname -> unique IP).
2. **Drift & Shadow IT Detection Engine**
   - Classifies assets into `shadow_it`, `ghost_ci`, `attribute_drift` (with configurable ignore list), and `in_sync`.
   - Deterministic SHA-256 deduplication fingerprints and severity scoring (`low`/`medium`/`high`/`critical`).
   - Human-in-the-loop (HITL) reconciliation proposals (`create_ci`, `update_attributes`, `retire_ci`, `ignore_with_reason`) — **zero blind auto-delete**.
3. **Business Service Impact Map**
   - Cycle-safe BFS/DFS blast-radius traversal across `Host -> ProcessGroup -> Service -> BusinessService / Appliance`.
   - Computes impacted Business Services, highest SLA tier (`tier0`–`tier3`), criticality score (`0–100`), and upstream/downstream paths for GLPI `Ticket` and `Change` records.
4. **Native GLPI 11/12 Tabler UI & Strict CSP**
   - Native Tabler/Bootstrap cards, badges, tables, and icons (`--tblr-*`, `ti ti-*`).
   - Strict CSP (`script-src 'self'`, `style-src 'self'`, zero inline `<script>` or `<style>`).
   - GLPI 12 runtime-safe: guards `Hooks::CSRF_COMPLIANT`, uses `Hooks::SECURED_CONFIGS`, and avoids redeclaring `$rightname`.
5. **Fail-Open Ecosystem Integrations**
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
