# Architecture

`glpi-cmdb-drift` is structured as a modular, fail-open GLPI 11 & 12 plugin (`plugin/`, key `cmdbdrift`, namespace `GlpiPlugin\Cmdbdrift`).

## Component Overview

```
+-----------------------+     +-----------------------+
| Dynatrace Entities v2 |     | glpi-agent-rs (HMAC)  |
|   DynatraceAdapter    |     |    AgentRsAdapter     |
+-----------+-----------+     +-----------+-----------+
            |                             |
            +--------------+--------------+
                           v
                 +-------------------+
                 |  NormalizedAsset  |
                 +---------+---------+
                           |
           +---------------+---------------+
           v                               v
+---------------------+         +---------------------+
|     DriftEngine     |         |     ImpactGraph     |
|  - shadow_it        |         |  - Host             |
|  - ghost_ci         |         |  - ProcessGroup     |
|  - attribute_drift  |         |  - Service          |
|  - in_sync          |         |  - BusinessService  |
|  - HITL reconcile   |         +----------+----------+
+----------+----------+                    |
           |                               v
           |                    +---------------------+
           |                    |   ImpactAnalyzer    |
           |                    |  (Ticket / Change)  |
           |                    +----------+----------+
           +---------------+---------------+
                           v
                 +-------------------+
                 |  EcosystemBridge  |
                 |  (fail-open out)  |
                 +-------------------+
```

## Core Layers

1. **Discovery & Normalization (`SourceAdapter`, `DynatraceAdapter`, `AgentRsAdapter`, `NormalizedAsset`)**
   - External telemetry is normalized into immutable `NormalizedAsset` value objects with canonicalized lowercase hostnames/FQDNs/UUIDs, uppercase serials, sorted IP/port/tag sets, and normalized software version maps.
   - Deterministic matching priority: `uuid` -> `serial` -> `fqdn` -> `hostname` -> unique primary IP fallback.

2. **Drift & Shadow IT Engine (`DriftEngine`, `DriftFinding`)**
   - Produces deduplicated findings keyed by a deterministic SHA-256 fingerprint (`assetKey | type | sorted_drifted_fields`).
   - Enforces human-in-the-loop (HITL) approval in `applyReconciliation()` before any CMDB mutation is recorded or applied.

3. **Business Service Impact Map (`ImpactGraph`, `ImpactAnalyzer`, `ImpactTab`)**
   - Cycle-safe BFS traversal computes downstream blast radius and upstream dependencies with configurable max depth.
   - Embedded directly on GLPI `Ticket` and `Change` tabs using a strict-CSP SVG renderer (`public/js/cmdbdrift.js`).

4. **Database Schema (`plugin/hook.php`)**
   - `glpi_plugin_cmdbdrift_findings`: deduplicated drift/Shadow IT findings.
   - `glpi_plugin_cmdbdrift_reconciliations`: immutable HITL reconciliation audit log.
   - `glpi_plugin_cmdbdrift_edges`: persisted topology dependency edges.
