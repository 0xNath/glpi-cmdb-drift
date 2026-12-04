<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Cmdbdrift\DriftEngine;
use GlpiPlugin\Cmdbdrift\DriftFinding;
use GlpiPlugin\Cmdbdrift\NormalizedAsset;

$now = 1764800000;

$cmdbAssets = [
    // 1. Will be in_sync
    new NormalizedAsset(
        source: NormalizedAsset::SOURCE_CMDB,
        externalId: 'Computer:1',
        hostname: 'sync-host-01',
        fqdn: 'sync-host-01.corp.example',
        uuid: 'uuid-sync-01',
        osName: 'Debian',
        osVersion: '12.8',
        cpuCores: 4,
        ramMb: 8192,
        ipAddresses: ['10.0.1.10'],
        environment: 'staging',
        status: 'active',
        lastSeenAt: $now - 1000,
        cmdbItemtype: 'Computer',
        cmdbId: 1,
    ),
    // 2. Will have attribute_drift (OS version & RAM changed)
    new NormalizedAsset(
        source: NormalizedAsset::SOURCE_CMDB,
        externalId: 'Computer:2',
        hostname: 'drift-host-01',
        fqdn: 'drift-host-01.corp.example',
        uuid: 'uuid-drift-01',
        osName: 'Debian',
        osVersion: '12.5',
        cpuCores: 8,
        ramMb: 16384,
        ipAddresses: ['10.0.1.20'],
        environment: 'production',
        criticality: 'tier1',
        status: 'active',
        lastSeenAt: $now - 1000,
        cmdbItemtype: 'Computer',
        cmdbId: 2,
    ),
    // 3. Will be ghost_ci (active in CMDB, unseen for 20 days > 14 days threshold)
    new NormalizedAsset(
        source: NormalizedAsset::SOURCE_CMDB,
        externalId: 'Computer:3',
        hostname: 'ghost-host-01',
        fqdn: 'ghost-host-01.corp.example',
        uuid: 'uuid-ghost-01',
        environment: 'production',
        status: 'active',
        lastSeenAt: $now - (20 * 86400),
        cmdbItemtype: 'Computer',
        cmdbId: 3,
    ),
    // 4. Retired CMDB CI must NOT be flagged as ghost_ci
    new NormalizedAsset(
        source: NormalizedAsset::SOURCE_CMDB,
        externalId: 'Computer:4',
        hostname: 'retired-host-01',
        uuid: 'uuid-retired-01',
        status: 'retired',
        lastSeenAt: $now - (90 * 86400),
        cmdbItemtype: 'Computer',
        cmdbId: 4,
    ),
];

$liveAssets = [
    // Matches sync-host-01 cleanly
    new NormalizedAsset(
        source: NormalizedAsset::SOURCE_AGENT_RS,
        externalId: 'agent-1',
        hostname: 'sync-host-01',
        fqdn: 'sync-host-01.corp.example',
        uuid: 'uuid-sync-01',
        osName: 'Debian',
        osVersion: '12.8',
        cpuCores: 4,
        ramMb: 8192,
        ipAddresses: ['10.0.1.10'],
        environment: 'staging',
        lastSeenAt: $now - 300,
    ),
    // Matches drift-host-01 with drifted OS & RAM
    new NormalizedAsset(
        source: NormalizedAsset::SOURCE_AGENT_RS,
        externalId: 'agent-2',
        hostname: 'drift-host-01',
        fqdn: 'drift-host-01.corp.example',
        uuid: 'uuid-drift-01',
        osName: 'Debian',
        osVersion: '12.8',
        cpuCores: 8,
        ramMb: 32768,
        ipAddresses: ['10.0.1.20'],
        environment: 'production',
        criticality: 'tier1',
        lastSeenAt: $now - 300,
    ),
    // Shadow IT (prod + sensitive port 22 + internet-facing -> critical)
    new NormalizedAsset(
        source: NormalizedAsset::SOURCE_DYNATRACE,
        externalId: 'HOST-SHADOW-1',
        hostname: 'shadow-gpu-01',
        uuid: 'uuid-shadow-01',
        openPorts: [22, 443],
        tags: ['env:production', 'internet-facing'],
        environment: 'production',
        criticality: 'tier1',
        lastSeenAt: $now - 600,
    ),
    // Stale unknown live asset outside 24h freshness window -> ignored
    new NormalizedAsset(
        source: NormalizedAsset::SOURCE_DYNATRACE,
        externalId: 'HOST-OLD-UNKNOWN',
        hostname: 'ephemeral-ci-runner',
        uuid: 'uuid-old-ephemeral',
        lastSeenAt: $now - (48 * 3600),
    ),
];

$engine = new DriftEngine(freshnessWindowHours: 24, staleThresholdDays: 14, ignoreFields: []);
$findings = $engine->analyze($cmdbAssets, $liveAssets, $now);

$byHost = [];
foreach ($findings as $f) {
    $byHost[$f->hostname] = $f;
}

assertSame(4, count($findings), 'Expected 4 findings (in_sync, attribute_drift, ghost_ci, shadow_it)');
assertSame(DriftFinding::TYPE_IN_SYNC, $byHost['sync-host-01']->type, 'sync-host-01 must be in_sync');
assertSame(DriftFinding::TYPE_ATTRIBUTE_DRIFT, $byHost['drift-host-01']->type, 'drift-host-01 must be attribute_drift');
assertTrue(isset($byHost['drift-host-01']->diffs['os_version']), 'os_version drift must be detected');
assertTrue(isset($byHost['drift-host-01']->diffs['ram_mb']), 'ram_mb drift must be detected');
assertSame(DriftFinding::TYPE_GHOST_CI, $byHost['ghost-host-01']->type, 'ghost-host-01 must be ghost_ci');
assertSame(DriftFinding::TYPE_SHADOW_IT, $byHost['shadow-gpu-01']->type, 'shadow-gpu-01 must be shadow_it');
assertSame(DriftFinding::SEVERITY_CRITICAL, $byHost['shadow-gpu-01']->severity, 'Prod exposed shadow IT must be critical');
assertTrue(!isset($byHost['retired-host-01']), 'Retired CMDB CI must not be flagged as ghost_ci');
assertTrue(!isset($byHost['ephemeral-ci-runner']), 'Stale unknown live asset outside freshness window must not be flagged');

// Deterministic deduplication fingerprint test
$secondRun = $engine->analyze($cmdbAssets, $liveAssets, $now + 60);
$secondByHost = [];
foreach ($secondRun as $f) {
    $secondByHost[$f->hostname] = $f;
}
assertSame(
    $byHost['drift-host-01']->fingerprint,
    $secondByHost['drift-host-01']->fingerprint,
    'Deduplication fingerprint must be deterministic across runs'
);

// Ignore fields test: ignoring os_version and ram_mb should turn drift-host-01 into in_sync
$ignoreEngine = new DriftEngine(24, 14, ['os_version', 'ram_mb']);
$ignoredRun = $ignoreEngine->analyze([$cmdbAssets[1]], [$liveAssets[1]], $now);
assertSame(DriftFinding::TYPE_IN_SYNC, $ignoredRun[0]->type, 'Ignored fields must suppress attribute_drift');

// --- HITL reconciliation safeguards ---
$ghostFinding = $byHost['ghost-host-01'];

assertThrows(
    \DomainException::class,
    static fn () => $engine->applyReconciliation($ghostFinding, 'delete_ci', 'alice', ['approved' => true]),
    'Blind delete_ci must be forbidden'
);

assertThrows(
    \DomainException::class,
    static fn () => $engine->applyReconciliation($ghostFinding, DriftFinding::PROPOSAL_RETIRE_CI, 'alice', ['approved' => false]),
    'Unapproved reconciliation must be rejected'
);

assertThrows(
    \InvalidArgumentException::class,
    static fn () => $engine->applyReconciliation($ghostFinding, DriftFinding::PROPOSAL_RETIRE_CI, 'auto', ['approved' => true]),
    'Automated/non-human approver must be rejected'
);

assertThrows(
    \InvalidArgumentException::class,
    static fn () => $engine->applyReconciliation($ghostFinding, DriftFinding::PROPOSAL_IGNORE_WITH_REASON, 'alice', ['approved' => true, 'reason' => '']),
    'ignore_with_reason must require a non-empty reason'
);

$approvedDecision = $engine->applyReconciliation($ghostFinding, DriftFinding::PROPOSAL_RETIRE_CI, 'alice', [
    'approved'   => true,
    'reason'     => 'Decommissioned in datacenter B',
    'applied_at' => $now,
]);
assertSame(DriftFinding::STATUS_APPLIED, $approvedDecision['new_status'], 'Approved retire_ci must succeed');
assertSame('alice', $approvedDecision['approver'], 'Approver must be recorded');

finishSuite('drift_engine_test');
