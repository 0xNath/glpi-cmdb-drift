# Roadmap

## v0.1.0 (Current)
- Read-only Dynatrace Entities API v2 adapter with SSRF checks and pagination cap.
- HMAC-SHA256 verified `glpi-agent-rs` telemetry snapshot ingestion.
- Drift & Shadow IT engine (`shadow_it`, `ghost_ci`, `attribute_drift`, `in_sync`) with HITL reconciliation safeguards.
- Cycle-safe Business Service Impact Map (`ImpactGraph`, `ImpactAnalyzer`, `ImpactTab`) for Tickets and Changes.
- Fail-open `EcosystemBridge` and GLPI 11/12 native Tabler UI.

## v0.2.0 (Planned)
- Scheduled GLPI CronTask (`CronTask::register`) for periodic Dynatrace sync and drift snapshot persistence.
- Live GLPI DB repository adapters for `Computer`, `NetworkEquipment`, `Software`, and `Appliance` read/write reconciliation execution.
- Webhook endpoint (`front/ingest.php`) for push-based `glpi-agent-rs` snapshot delivery.

## v0.3.0 (Planned)
- Additional read-only discovery adapters (Kubernetes/Prometheus, AWS/Azure cloud inventory).
- Historical drift trend charts and SLA impact reports.
- Full end-to-end tests against live GLPI 11 and GLPI 12 containers.
