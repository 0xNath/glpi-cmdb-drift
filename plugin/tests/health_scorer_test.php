<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Cmdbdrift\DriftFinding;
use GlpiPlugin\Cmdbdrift\HealthScorer;

$now = 1764800000;
$scorer = new HealthScorer();

// 1. Empty findings => 100.0 (Grade A, stable).
$empty = $scorer->score([], null, $now);
assertSame(100.0, $empty['score'], 'Empty dataset must score 100.0');
assertSame('A', $empty['grade'], 'Score 100.0 must be Grade A');
assertSame(HealthScorer::TREND_STABLE, $empty['trend'], 'No previous score must report stable trend');

// 2. All in-sync => 100.0, improving vs 92.0.
$inSync1 = new DriftFinding(
    type: DriftFinding::TYPE_IN_SYNC,
    severity: DriftFinding::SEVERITY_LOW,
    fingerprint: DriftFinding::computeFingerprint('host:web-01', DriftFinding::TYPE_IN_SYNC),
    source: 'glpi-agent-rs',
    assetKey: 'host:web-01',
    hostname: 'web-01',
    detectedAt: $now - 600,
    metadata: ['entity' => 'EU-West', 'environment' => 'production', 'criticality' => 'tier1'],
);
$inSync2 = new DriftFinding(
    type: DriftFinding::TYPE_IN_SYNC,
    severity: DriftFinding::SEVERITY_LOW,
    fingerprint: DriftFinding::computeFingerprint('host:dev-01', DriftFinding::TYPE_IN_SYNC),
    source: 'glpi-agent-rs',
    assetKey: 'host:dev-01',
    hostname: 'dev-01',
    detectedAt: $now - 600,
    metadata: ['entity' => 'US-East', 'environment' => 'development', 'criticality' => 'tier3'],
);

$healthy = $scorer->score([$inSync1, $inSync2], 92.0, $now);
assertSame(100.0, $healthy['score'], 'All in-sync assets must score 100.0');
assertSame(HealthScorer::TREND_IMPROVING, $healthy['trend'], 'Score 100.0 vs 92.0 must be improving');
assertSame(8.0, $healthy['trend_delta'], 'Trend delta must be +8.0');

// 3. Mixed findings: production weighting + Shadow IT penalty + Ghost CI decay + critical drift age.
$shadowProd = new DriftFinding(
    type: DriftFinding::TYPE_SHADOW_IT,
    severity: DriftFinding::SEVERITY_CRITICAL,
    fingerprint: DriftFinding::computeFingerprint('host:ml-gpu-shadow-01', DriftFinding::TYPE_SHADOW_IT),
    source: 'dynatrace',
    assetKey: 'host:ml-gpu-shadow-01',
    hostname: 'ml-gpu-shadow-01',
    detectedAt: $now - (4 * 86400), // 4 days old critical finding => 6.0 age penalty
    metadata: ['entity' => 'EU-West', 'environment' => 'production', 'criticality' => 'tier0'],
);
$ghostStale = new DriftFinding(
    type: DriftFinding::TYPE_GHOST_CI,
    severity: DriftFinding::SEVERITY_MEDIUM,
    fingerprint: DriftFinding::computeFingerprint('host:legacy-01', DriftFinding::TYPE_GHOST_CI),
    source: 'glpi_cmdb',
    assetKey: 'host:legacy-01',
    hostname: 'legacy-01',
    detectedAt: $now - 3600,
    metadata: [
        'entity'       => 'US-East',
        'environment'  => 'production',
        'criticality'  => 'tier2',
        'last_seen_at' => $now - (24 * 86400), // 10 days past 14d threshold => 2.5 + 2.5 = 5.0 ghost decay
    ],
);

$mixed = $scorer->score([$inSync1, $inSync2, $shadowProd, $ghostStale], 80.0, $now);
assertTrue($mixed['score'] < 50.0 && $mixed['score'] >= 0.0, 'Mixed critical findings must significantly reduce score');
assertSame(HealthScorer::TREND_DEGRADING, $mixed['trend'], 'Drop from 80.0 must be degrading');
assertTrue($mixed['penalties']['shadow_it'] > 0.0, 'Shadow IT penalty must be applied');
assertSame(10.0, $mixed['penalties']['shadow_it'], 'Prod critical Shadow IT penalty must be 10.0');
assertSame(5.0, $mixed['penalties']['ghost_ci_decay'], 'Ghost CI decay must include staleness over threshold');
assertSame(6.0, $mixed['penalties']['critical_drift_age'], '4-day old critical drift must incur 6.0 age penalty');

// 4. Resolved findings (applied/ignored) do not incur open penalties.
$resolvedShadow = new DriftFinding(
    type: DriftFinding::TYPE_SHADOW_IT,
    severity: DriftFinding::SEVERITY_CRITICAL,
    fingerprint: DriftFinding::computeFingerprint('host:resolved-01', DriftFinding::TYPE_SHADOW_IT),
    source: 'dynatrace',
    assetKey: 'host:resolved-01',
    hostname: 'resolved-01',
    status: DriftFinding::STATUS_APPLIED,
    detectedAt: $now - (5 * 86400),
    metadata: ['entity' => 'EU-West', 'environment' => 'production'],
);
$afterReconcile = $scorer->score([$inSync1, $resolvedShadow], 99.5, $now);
assertSame(100.0, $afterReconcile['score'], 'Applied findings must not incur open penalties');
assertSame(HealthScorer::TREND_STABLE, $afterReconcile['trend'], 'Delta within ±1.0 must be stable');

// 5. Per-entity scoring partitions cleanly and includes global rollup.
$byEntity = $scorer->scoreByEntity(
    [$inSync1, $inSync2, $shadowProd, $ghostStale],
    ['EU-West' => 90.0, 'US-East' => 50.0, 'global' => 60.0],
    $now
);
assertTrue(isset($byEntity['global'], $byEntity['entities']['EU-West'], $byEntity['entities']['US-East']), 'scoreByEntity must include global and each entity');
assertSame(2, $byEntity['entities']['EU-West']['total_assets'], 'EU-West must contain 2 findings');
assertSame(2, $byEntity['entities']['US-East']['total_assets'], 'US-East must contain 2 findings');
assertSame(HealthScorer::TREND_DEGRADING, $byEntity['entities']['EU-West']['trend'], 'EU-West drop from 90.0 must be degrading');

finishSuite('health_scorer_test');
