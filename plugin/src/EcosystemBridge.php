<?php

declare(strict_types=1);

namespace GlpiPlugin\Cmdbdrift;

/**
 * Fail-open integration bridge with the GLPI observability & operations ecosystem:
 * - glpi-changeguard (change risk scoring)
 * - glpi-warroom (affected business services)
 * - glpi-realtime (live drift/impact push)
 * - glpi-hive (optional AI root-cause / remediation summary)
 * - glpi-siem-bridge (structured audit trail on reconciliations & Shadow IT alerts)
 */
final class EcosystemBridge
{
    /** @var array<string, string> */
    private array $config;

    /**
     * @param array<string, string>|null $config
     */
    public function __construct(?array $config = null)
    {
        $this->config = $config ?? Config::getAll();
    }

    /**
     * Export Business Service impact score & factors for glpi-changeguard.
     *
     * @param array<string, mixed> $impactSummary Output from ImpactAnalyzer::analyzeRecord()
     * @return array<string, mixed>
     */
    public function exportChangeGuardRisk(array $impactSummary, ?callable $sink = null): array
    {
        $payload = [
            'source'                     => 'cmdbdrift',
            'record_type'                => (string) ($impactSummary['record_type'] ?? 'Change'),
            'record_id'                  => (int) ($impactSummary['record_id'] ?? 0),
            'risk_score'                 => (int) ($impactSummary['criticality_score'] ?? 0),
            'risk_level'                 => (string) ($impactSummary['risk_level'] ?? 'low'),
            'highest_sla_tier'           => (string) ($impactSummary['highest_sla_tier'] ?? 'none'),
            'impacted_service_count'     => count((array) ($impactSummary['impacted_business_services'] ?? [])),
            'summary'                    => (string) ($impactSummary['summary'] ?? ''),
            'delivered'                  => false,
        ];

        if (($this->config['enable_changeguard'] ?? '1') !== '1') {
            return $payload;
        }

        if ($sink !== null) {
            try {
                $sink($payload);
                $payload['delivered'] = true;
            } catch (\Throwable) {
                $payload['delivered'] = false;
            }
        }

        return $payload;
    }

    /**
     * Export affected Business Services and SLA tiers for glpi-warroom.
     *
     * @param array<string, mixed> $impactSummary
     * @return array<string, mixed>
     */
    public function exportWarRoomServices(array $impactSummary, ?callable $sink = null): array
    {
        $services = [];
        foreach ((array) ($impactSummary['impacted_business_services'] ?? []) as $svc) {
            if (!is_array($svc)) {
                continue;
            }
            $services[] = [
                'id'       => (string) ($svc['id'] ?? ''),
                'name'     => (string) ($svc['label'] ?? ''),
                'sla_tier' => (string) ($svc['sla_tier'] ?? 'none'),
                'type'     => (string) ($svc['type'] ?? ImpactGraph::TYPE_BUSINESS_SERVICE),
            ];
        }

        $payload = [
            'source'            => 'cmdbdrift',
            'record_type'       => (string) ($impactSummary['record_type'] ?? 'Ticket'),
            'record_id'         => (int) ($impactSummary['record_id'] ?? 0),
            'highest_sla_tier'  => (string) ($impactSummary['highest_sla_tier'] ?? 'none'),
            'criticality_score' => (int) ($impactSummary['criticality_score'] ?? 0),
            'services'          => $services,
            'delivered'         => false,
        ];

        if (($this->config['enable_warroom'] ?? '1') !== '1') {
            return $payload;
        }

        if ($sink !== null) {
            try {
                $sink($payload);
                $payload['delivered'] = true;
            } catch (\Throwable) {
                $payload['delivered'] = false;
            }
        }

        return $payload;
    }

    /**
     * Publish a live drift or impact update to glpi-realtime (fail-open).
     *
     * @param array<string, mixed> $payload
     */
    public function publishRealtimeEvent(string $eventType, array $payload, ?callable $emitter = null): bool
    {
        if (($this->config['enable_realtime'] ?? '1') !== '1') {
            return false;
        }

        $envelope = [
            'channel'   => 'cmdbdrift',
            'event'     => $eventType,
            'timestamp' => time(),
            'data'      => $payload,
        ];

        try {
            if ($emitter !== null) {
                $emitter($envelope);
                return true;
            }

            if (class_exists('GlpiPlugin\\Realtime\\Publisher') && method_exists('GlpiPlugin\\Realtime\\Publisher', 'publish')) {
                \GlpiPlugin\Realtime\Publisher::publish('cmdbdrift', $eventType, $envelope);
                return true;
            }
        } catch (\Throwable) {
            return false;
        }

        return false;
    }

    /**
     * Request an optional AI root-cause / remediation summary from glpi-hive (fail-open).
     *
     * @param array<string, mixed> $context
     * @return array<string, mixed>|null
     */
    public function requestHiveSummary(array $context, ?callable $provider = null): ?array
    {
        if (($this->config['enable_hive'] ?? '0') !== '1') {
            return null;
        }

        try {
            if ($provider !== null) {
                $result = $provider($context);
                return is_array($result) ? $result : null;
            }
        } catch (\Throwable) {
            return null;
        }

        return null;
    }

    /**
     * Emit a structured audit event to glpi-siem-bridge on reconciliations and Shadow IT alerts (fail-open).
     *
     * @param array<string, mixed> $details
     */
    public function emitSiemAuditEvent(string $action, array $details, ?callable $emitter = null): bool
    {
        if (($this->config['enable_siem_bridge'] ?? '1') !== '1') {
            return false;
        }

        $event = [
            'plugin'    => 'cmdbdrift',
            'category'  => 'cmdb_drift_audit',
            'action'    => $action,
            'timestamp' => gmdate('c'),
            'details'   => $details,
        ];

        try {
            if ($emitter !== null) {
                $emitter($event);
                return true;
            }

            if (class_exists('GlpiPlugin\\Siembridge\\AuditEmitter') && method_exists('GlpiPlugin\\Siembridge\\AuditEmitter', 'emit')) {
                \GlpiPlugin\Siembridge\AuditEmitter::emit($event);
                return true;
            }
        } catch (\Throwable) {
            return false;
        }

        return false;
    }
}
