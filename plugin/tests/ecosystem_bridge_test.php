<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Cmdbdrift\EcosystemBridge;

$impactSummary = [
    'record_type'                => 'Change',
    'record_id'                  => 55,
    'highest_sla_tier'           => 'tier0',
    'criticality_score'          => 92,
    'risk_level'                 => 'critical',
    'summary'                    => 'Change #55 impacts 1 Business Service(s) [Online Checkout], highest SLA TIER0 (score 92/100).',
    'impacted_business_services' => [
        ['id' => 'bs:checkout', 'label' => 'Online Checkout', 'sla_tier' => 'tier0', 'type' => 'BusinessService'],
    ],
];

$bridge = new EcosystemBridge([
    'enable_changeguard' => '1',
    'enable_warroom'     => '1',
    'enable_realtime'    => '1',
    'enable_hive'        => '1',
    'enable_siem_bridge' => '1',
]);

// 1. glpi-changeguard export + fail-open on throwing sink
$cgDelivered = null;
$cgOk = $bridge->exportChangeGuardRisk($impactSummary, static function (array $p) use (&$cgDelivered): void {
    $cgDelivered = $p;
});
assertTrue($cgOk['delivered'], 'ChangeGuard export must mark delivered=true on success');
assertSame(92, $cgDelivered['risk_score'], 'ChangeGuard risk_score must match criticality_score');

$cgFailOpen = $bridge->exportChangeGuardRisk($impactSummary, static function (): void {
    throw new \RuntimeException('changeguard offline');
});
assertTrue(!$cgFailOpen['delivered'], 'ChangeGuard export must fail open when sink throws');

// 2. glpi-warroom export
$wr = $bridge->exportWarRoomServices($impactSummary, static function (array $p): void {
    assertSame(1, count($p['services']), 'WarRoom payload must contain impacted service');
});
assertTrue($wr['delivered'], 'WarRoom export must succeed');
assertSame('Online Checkout', $wr['services'][0]['name'], 'WarRoom service name must match');

// 3. glpi-realtime publish + fail-open
$rtSent = null;
assertTrue(
    $bridge->publishRealtimeEvent('drift.detected', ['hostname' => 'shadow-01'], static function (array $env) use (&$rtSent): void {
        $rtSent = $env;
    }),
    'Realtime publish must return true on success'
);
assertSame('cmdbdrift', $rtSent['channel'], 'Realtime channel must be cmdbdrift');
assertTrue(
    !$bridge->publishRealtimeEvent('drift.detected', [], static function (): void {
        throw new \RuntimeException('ws down');
    }),
    'Realtime publish must fail open on error'
);

// 4. glpi-siem-bridge audit emit + fail-open
$siemEvent = null;
assertTrue(
    $bridge->emitSiemAuditEvent('reconciliation_retire_ci', ['approver' => 'alice'], static function (array $e) use (&$siemEvent): void {
        $siemEvent = $e;
    }),
    'SIEM audit emit must return true on success'
);
assertSame('cmdb_drift_audit', $siemEvent['category'], 'SIEM audit category must match');
assertTrue(
    !$bridge->emitSiemAuditEvent('shadow_it_alert', [], static function (): void {
        throw new \RuntimeException('siem offline');
    }),
    'SIEM audit emit must fail open on error'
);

// 5. glpi-hive optional AI summary + fail-open
$hive = $bridge->requestHiveSummary($impactSummary, static fn (array $ctx): array => [
    'root_cause'  => 'Database host maintenance impacts Online Checkout.',
    'remediation' => 'Schedule change outside peak hours.',
]);
assertSame('Database host maintenance impacts Online Checkout.', $hive['root_cause'] ?? null, 'Hive summary must return array');
assertSame(
    null,
    $bridge->requestHiveSummary($impactSummary, static function (): array {
        throw new \RuntimeException('hive unavailable');
    }),
    'Hive summary must return null fail-open on error'
);

finishSuite('ecosystem_bridge_test');
