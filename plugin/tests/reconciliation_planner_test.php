<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Cmdbdrift\DriftFinding;
use GlpiPlugin\Cmdbdrift\ReconciliationPlanner;

$now = 1764800000;
$planner = new ReconciliationPlanner('test-batch-secret-key');

$driftFinding = new DriftFinding(
    type: DriftFinding::TYPE_ATTRIBUTE_DRIFT,
    severity: DriftFinding::SEVERITY_HIGH,
    fingerprint: DriftFinding::computeFingerprint('host:web-prod-01', DriftFinding::TYPE_ATTRIBUTE_DRIFT, ['os_version', 'ram_mb']),
    source: 'glpi-agent-rs',
    assetKey: 'host:web-prod-01',
    hostname: 'web-prod-01',
    cmdbItemtype: 'Computer',
    cmdbId: 101,
    diffs: [
        'os_version' => ['cmdb' => '12.5', 'live' => '12.8'],
        'ram_mb'     => ['cmdb' => 16384, 'live' => 32768],
    ],
    proposals: [
        DriftFinding::PROPOSAL_UPDATE_ATTRIBUTES,
        DriftFinding::PROPOSAL_IGNORE_WITH_REASON,
    ],
);

$ghostFinding = new DriftFinding(
    type: DriftFinding::TYPE_GHOST_CI,
    severity: DriftFinding::SEVERITY_MEDIUM,
    fingerprint: DriftFinding::computeFingerprint('host:legacy-09', DriftFinding::TYPE_GHOST_CI),
    source: 'glpi_cmdb',
    assetKey: 'host:legacy-09',
    hostname: 'legacy-09',
    cmdbItemtype: 'Computer',
    cmdbId: 102,
    diffs: [
        'live_presence' => ['cmdb' => 'active', 'live' => null],
    ],
    proposals: [
        DriftFinding::PROPOSAL_RETIRE_CI,
        DriftFinding::PROPOSAL_IGNORE_WITH_REASON,
    ],
);

// 1. Zero auto-delete invariant is strictly enforced.
assertThrows(
    \DomainException::class,
    static fn () => $planner->createBatch([
        ['finding' => $ghostFinding, 'action' => 'delete_ci'],
    ], 'alice@corp.example', $now),
    'delete_ci must be unconditionally rejected'
);

// 2. Non-human planner rejected.
assertThrows(
    \InvalidArgumentException::class,
    static fn () => $planner->createBatch([
        ['finding' => $driftFinding, 'action' => DriftFinding::PROPOSAL_UPDATE_ATTRIBUTES],
    ], 'system', $now),
    'System planner must be rejected'
);

// 3. Create valid dry-run batch with field-by-field diffs & rollback snapshot.
$batch = $planner->createBatch([
    ['finding' => $driftFinding, 'action' => DriftFinding::PROPOSAL_UPDATE_ATTRIBUTES],
    ['finding' => $ghostFinding, 'action' => DriftFinding::PROPOSAL_RETIRE_CI],
], 'alice@corp.example', $now);

assertSame(ReconciliationPlanner::STATUS_DRY_RUN, $batch['status'], 'New batch must be in dry_run status');
assertTrue($batch['zero_delete_verified'], 'Batch must affirm zero_delete_verified');
assertSame(2, $batch['summary']['total_operations'], 'Batch must contain 2 operations');
assertSame(1, $batch['summary']['update_attributes'], 'Summary must count 1 update_attributes');
assertSame(1, $batch['summary']['retire_ci'], 'Summary must count 1 retire_ci');
assertSame(2, count($batch['operations'][0]['field_diffs']), 'Attribute drift op must expose exact field-by-field diffs');
assertSame('12.5', $batch['operations'][0]['field_diffs'][0]['before'], 'Before value must match CMDB');
assertSame('12.8', $batch['operations'][0]['field_diffs'][0]['after'], 'After value must match live');
assertSame(2, count($batch['rollback_snapshot']['items']), 'Rollback snapshot must cover every operation in batch');
assertTrue($planner->verifyApprovalToken($batch, $batch['approval_token']), 'Valid approval token must verify');

// 4. Tampering with batch operations invalidates approval token.
$tampered = $batch;
$tampered['operations'][1]['action'] = DriftFinding::PROPOSAL_IGNORE_WITH_REASON;
assertTrue(!$planner->verifyApprovalToken($tampered, $batch['approval_token']), 'Tampered batch must fail token verification');

// 5. Applying without valid approval token is rejected.
assertThrows(
    \DomainException::class,
    static fn () => $planner->applyBatch($batch, 'bob@corp.example', 'wrong-token', null, $now + 60),
    'Mismatched approval token must be rejected'
);

// 6. Applying with valid human approver and approval token succeeds.
$receipt = $planner->applyBatch($batch, 'bob@corp.example', $batch['approval_token'], null, $now + 60);
assertSame(ReconciliationPlanner::STATUS_APPLIED, $receipt['status'], 'Approved batch must transition to applied');
assertSame(2, $receipt['applied_count'], 'Receipt must record 2 applied decisions');
assertSame('bob@corp.example', $receipt['approver'], 'Receipt must record human approver');
assertSame($batch['rollback_snapshot']['snapshot_id'], $receipt['rollback_snapshot']['snapshot_id'], 'Receipt must preserve rollback snapshot');

finishSuite('reconciliation_planner_test');
