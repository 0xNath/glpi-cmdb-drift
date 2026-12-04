# Ecosystem Integrations

All integrations in `GlpiPlugin\Cmdbdrift\EcosystemBridge` are **fail-open**: if a peer plugin is not installed, disabled, or throws an error, `glpi-cmdb-drift` degrades gracefully without interrupting GLPI or CMDB reconciliation.

| Peer Plugin | Integration Method | Data Exchanged |
| :--- | :--- | :--- |
| **`glpi-changeguard`** | `exportChangeGuardRisk()` | Change criticality score (`0–100`), risk level, highest SLA tier, and impacted Business Service count. |
| **`glpi-warroom`** | `exportWarRoomServices()` | List of affected Business Services / Appliances with SLA tiers for incident war rooms. |
| **`glpi-realtime`** | `publishRealtimeEvent()` | Live WebSocket push events (`drift.detected`, `drift.reconciled`, `impact.updated`) on channel `cmdbdrift`. |
| **`glpi-hive`** | `requestHiveSummary()` | Optional AI-generated root-cause and remediation summary (disabled by default; returns `null` when unavailable). |
| **`glpi-siem-bridge`** | `emitSiemAuditEvent()` | Structured audit events on HITL reconciliations and high/critical Shadow IT alerts. |
