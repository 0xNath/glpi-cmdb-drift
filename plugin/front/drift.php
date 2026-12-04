<?php

declare(strict_types=1);

/**
 * -------------------------------------------------------------------------
 * glpi-cmdb-drift - Drift & Shadow IT Dashboard (Native GLPI Tabler UI)
 * -------------------------------------------------------------------------
 */

use GlpiPlugin\Cmdbdrift\CsvExporter;
use GlpiPlugin\Cmdbdrift\DriftEngine;
use GlpiPlugin\Cmdbdrift\DriftFinding;
use GlpiPlugin\Cmdbdrift\EcosystemBridge;
use GlpiPlugin\Cmdbdrift\HealthScorer;
use GlpiPlugin\Cmdbdrift\ImpactAnalyzer;
use GlpiPlugin\Cmdbdrift\ImpactGraph;
use GlpiPlugin\Cmdbdrift\ImpactTab;
use GlpiPlugin\Cmdbdrift\Menu;
use GlpiPlugin\Cmdbdrift\NormalizedAsset;
use GlpiPlugin\Cmdbdrift\OwnerAttributor;
use GlpiPlugin\Cmdbdrift\ReconciliationPlanner;

if (!defined('GLPI_ROOT')) {
    $glpiIncludes = dirname(__DIR__, 3) . '/inc/includes.php';
    if (is_file($glpiIncludes)) {
        require_once $glpiIncludes;
    }
}

if (class_exists('Session') && method_exists('Session', 'checkLoginUser')) {
    \Session::checkLoginUser();
    if (!Menu::canView()) {
        \Html::displayRightError();
        exit;
    }
}

$feedbackMessage = null;
$feedbackLevel = 'info';
$plannedBatch = null;

// Sample in-memory dataset for initial dashboard preview when DB table is empty.
$now = time();
$cmdbAssets = [
    new NormalizedAsset(
        source: NormalizedAsset::SOURCE_CMDB,
        externalId: 'Computer:101',
        hostname: 'web-prod-01',
        fqdn: 'web-prod-01.corp.example',
        uuid: '11111111-1111-1111-1111-111111111101',
        osName: 'Debian',
        osVersion: '12.5',
        cpuCores: 8,
        ramMb: 16384,
        ipAddresses: ['10.20.1.10'],
        environment: 'production',
        criticality: 'tier1',
        status: 'active',
        lastSeenAt: $now - 3600,
        cmdbItemtype: 'Computer',
        cmdbId: 101,
    ),
    new NormalizedAsset(
        source: NormalizedAsset::SOURCE_CMDB,
        externalId: 'Computer:102',
        hostname: 'legacy-batch-09',
        fqdn: 'legacy-batch-09.corp.example',
        uuid: '11111111-1111-1111-1111-111111111102',
        osName: 'Debian',
        osVersion: '11.9',
        cpuCores: 4,
        ramMb: 8192,
        ipAddresses: ['10.20.2.99'],
        environment: 'production',
        criticality: 'tier2',
        status: 'active',
        lastSeenAt: $now - (21 * 86400),
        cmdbItemtype: 'Computer',
        cmdbId: 102,
    ),
];

$liveAssets = [
    new NormalizedAsset(
        source: NormalizedAsset::SOURCE_AGENT_RS,
        externalId: 'agent-web-prod-01',
        hostname: 'web-prod-01',
        fqdn: 'web-prod-01.corp.example',
        uuid: '11111111-1111-1111-1111-111111111101',
        osName: 'Debian',
        osVersion: '12.8',
        cpuCores: 8,
        ramMb: 32768,
        ipAddresses: ['10.20.1.10'],
        runningServices: ['nginx', 'php-fpm'],
        openPorts: [80, 443],
        tags: ['env:production'],
        environment: 'production',
        criticality: 'tier1',
        lastSeenAt: $now - 600,
    ),
    new NormalizedAsset(
        source: NormalizedAsset::SOURCE_DYNATRACE,
        externalId: 'HOST-SHADOW99',
        hostname: 'ml-gpu-shadow-01',
        fqdn: 'ml-gpu-shadow-01.corp.example',
        uuid: '99999999-9999-9999-9999-999999999999',
        osName: 'Ubuntu',
        osVersion: '24.04',
        cpuCores: 16,
        ramMb: 65536,
        ipAddresses: ['10.20.9.55'],
        runningServices: ['triton'],
        openPorts: [22, 8080],
        tags: ['env:production', 'internet-facing', 'mz:ml-platform'],
        environment: 'production',
        criticality: 'tier1',
        lastSeenAt: $now - 300,
    ),
];

$engine = new DriftEngine();
$findings = $engine->analyze($cmdbAssets, $liveAssets, $now);
$attributor = new OwnerAttributor();
$healthScorer = new HealthScorer();
$planner = new ReconciliationPlanner();

// OWASP formula-injection safe CSV audit export.
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'GET' && ($_GET['export'] ?? '') === 'csv') {
    $exporter = new CsvExporter();
    $csv = $exporter->exportFindings($findings, $attributor);
    header('Content-Type: text/csv; charset=UTF-8');
    header('Content-Disposition: attachment; filename="cmdb-drift-audit.csv"');
    header('X-Content-Type-Options: nosniff');
    echo $csv;
    exit;
}

$operator = class_exists('Session') && method_exists('Session', 'getLoginUserID')
    ? ('user#' . (string) \Session::getLoginUserID())
    : 'operator';

$findingsByFingerprint = [];
foreach ($findings as $finding) {
    $findingsByFingerprint[$finding->fingerprint] = $finding;
}

// Handle single HITL reconciliation POST action.
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST' && isset($_POST['cmdbdrift_reconcile'])) {
    $targetFingerprint = (string) ($_POST['fingerprint'] ?? '');
    $action = (string) ($_POST['action'] ?? '');
    $reason = (string) ($_POST['reason'] ?? '');
    $approved = ($_POST['approved'] ?? '') === '1';

    if (isset($findingsByFingerprint[$targetFingerprint])) {
        try {
            $decision = $engine->applyReconciliation($findingsByFingerprint[$targetFingerprint], $action, $operator, [
                'approved' => $approved,
                'reason'   => $reason,
            ]);
            $bridge = new EcosystemBridge();
            $bridge->emitSiemAuditEvent('reconciliation_' . $action, $decision);
            $bridge->publishRealtimeEvent('drift.reconciled', $decision);
            $feedbackMessage = sprintf(
                'Reconciliation "%s" approved by %s for %s.',
                $decision['action'],
                $decision['approver'],
                $decision['hostname']
            );
            $feedbackLevel = 'success';
        } catch (\Throwable $e) {
            $feedbackMessage = $e->getMessage();
            $feedbackLevel = 'danger';
        }
    }
}

// Handle batch dry-run planning or approved batch execution.
if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST' && isset($_POST['cmdbdrift_batch_plan'])) {
    $selectedFingerprints = isset($_POST['batch_fingerprints']) && is_array($_POST['batch_fingerprints'])
        ? array_map('strval', $_POST['batch_fingerprints'])
        : [];
    $selections = [];
    foreach ($selectedFingerprints as $fp) {
        if (!isset($findingsByFingerprint[$fp])) {
            continue;
        }
        $finding = $findingsByFingerprint[$fp];
        if ($finding->proposals === []) {
            continue;
        }
        $selections[] = [
            'finding' => $finding,
            'action'  => $finding->proposals[0],
        ];
    }

    try {
        $plannedBatch = $planner->createBatch($selections, $operator, $now);
        $feedbackMessage = sprintf(
            'Dry-run reconciliation batch %s generated (%d operation(s), rollback snapshot %s). Review diffs below before approving.',
            $plannedBatch['batch_id'],
            $plannedBatch['summary']['total_operations'],
            $plannedBatch['rollback_snapshot']['snapshot_id']
        );
        $feedbackLevel = 'info';
    } catch (\Throwable $e) {
        $feedbackMessage = $e->getMessage();
        $feedbackLevel = 'danger';
    }
} elseif (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST' && isset($_POST['cmdbdrift_batch_apply'])) {
    $rawBatch = (string) ($_POST['batch_payload'] ?? '');
    $approvalToken = (string) ($_POST['approval_token'] ?? '');
    /** @var mixed $decodedBatch */
    $decodedBatch = json_decode($rawBatch, true);

    try {
        if (!is_array($decodedBatch)) {
            throw new \InvalidArgumentException('Invalid batch reconciliation payload.');
        }
        $receipt = $planner->applyBatch($decodedBatch, $operator, $approvalToken, $engine, $now);
        $bridge = new EcosystemBridge();
        $bridge->emitSiemAuditEvent('batch_reconciliation_applied', $receipt);
        $bridge->publishRealtimeEvent('drift.batch_reconciled', [
            'batch_id'      => $receipt['batch_id'],
            'approver'      => $receipt['approver'],
            'applied_count' => $receipt['applied_count'],
        ]);
        $feedbackMessage = sprintf(
            'Batch %s approved and applied by %s (%d operation(s), rollback snapshot preserved).',
            $receipt['batch_id'],
            $receipt['approver'],
            $receipt['applied_count']
        );
        $feedbackLevel = 'success';
    } catch (\Throwable $e) {
        $feedbackMessage = $e->getMessage();
        $feedbackLevel = 'danger';
    }
}

$counts = [
    DriftFinding::TYPE_SHADOW_IT       => 0,
    DriftFinding::TYPE_GHOST_CI        => 0,
    DriftFinding::TYPE_ATTRIBUTE_DRIFT => 0,
    DriftFinding::TYPE_IN_SYNC         => 0,
];
$ownerAttributions = [];
foreach ($findings as $finding) {
    if (isset($counts[$finding->type])) {
        $counts[$finding->type]++;
    }
    if ($finding->type === DriftFinding::TYPE_SHADOW_IT) {
        $ownerAttributions[$finding->fingerprint] = $attributor->attributeFinding($finding);
    }
}

$health = $healthScorer->score($findings, null, $now);
$healthGradeClass = match ($health['grade']) {
    'A'     => 'bg-green-lt text-green',
    'B'     => 'bg-azure-lt text-azure',
    'C'     => 'bg-yellow-lt text-yellow',
    'D'     => 'bg-orange-lt text-orange',
    default => 'bg-red-lt text-red',
};
$trendBadgeClass = match ($health['trend']) {
    HealthScorer::TREND_IMPROVING => 'bg-green-lt text-green',
    HealthScorer::TREND_DEGRADING => 'bg-red-lt text-red',
    default                       => 'bg-secondary-lt text-secondary',
};

// Build a sample Business Service Impact Map preview for the dashboard.
$graph = new ImpactGraph();
$graph->addNode('host:web-prod-01', ImpactGraph::TYPE_HOST, 'web-prod-01', [
    'cmdb_itemtype' => 'Computer',
    'cmdb_id'       => 101,
    'environment'   => 'production',
]);
$graph->addNode('pg:nginx', ImpactGraph::TYPE_PROCESS_GROUP, 'Nginx Ingress', ['environment' => 'production']);
$graph->addNode('svc:checkout', ImpactGraph::TYPE_SERVICE, 'Checkout API', ['environment' => 'production']);
$graph->addNode('bs:commerce', ImpactGraph::TYPE_BUSINESS_SERVICE, 'E-Commerce Storefront', [
    'sla_tier'    => 'tier0',
    'environment' => 'production',
]);
$graph->addEdge('host:web-prod-01', 'pg:nginx', 'hosts');
$graph->addEdge('pg:nginx', 'svc:checkout', 'routes');
$graph->addEdge('svc:checkout', 'bs:commerce', 'supports');

$impactAnalyzer = new ImpactAnalyzer($graph);
$impactPreview = $impactAnalyzer->analyzeRecord('Change', 1, [
    ['itemtype' => 'Computer', 'items_id' => 101],
]);

if (class_exists('Html') && method_exists('Html', 'header')) {
    \Html::header('CMDB Drift & Shadow IT', $_SERVER['PHP_SELF'] ?? '', 'assets', Menu::class);
}

$csrfToken = class_exists('Session') && method_exists('Session', 'getNewCSRFToken')
    ? \Session::getNewCSRFToken()
    : '';
?>
<div class="container-xl py-3 cmdbdrift-page">
    <div class="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
        <div>
            <h2 class="page-title mb-1">
                <i class="ti ti-radar-2 me-2"></i>CMDB Drift &amp; Shadow IT Discovery
            </h2>
            <div class="text-secondary small">
                Read-only reconciliation against Dynatrace Entities API v2 and glpi-agent-rs v0.2.0 delta webhooks.
            </div>
        </div>
        <div class="d-flex flex-wrap gap-2">
            <a class="btn btn-outline-primary" href="drift.php?export=csv">
                <i class="ti ti-download me-1"></i>Export Audit CSV
            </a>
            <a class="btn btn-outline-secondary" href="config.form.php">
                <i class="ti ti-settings me-1"></i>Configuration
            </a>
        </div>
    </div>

    <?php if ($feedbackMessage !== null): ?>
        <div class="alert alert-<?= htmlspecialchars($feedbackLevel, ENT_QUOTES, 'UTF-8') ?>" role="alert">
            <?= htmlspecialchars($feedbackMessage, ENT_QUOTES, 'UTF-8') ?>
        </div>
    <?php endif; ?>

    <div class="row row-cards mb-3">
        <div class="col-lg-4">
            <div class="card cmdbdrift-health-card h-100">
                <div class="card-body d-flex align-items-center gap-3">
                    <div
                        class="cmdbdrift-gauge-host"
                        data-cmdbdrift-gauge-score="<?= htmlspecialchars((string) $health['score'], ENT_QUOTES, 'UTF-8') ?>"
                        data-cmdbdrift-gauge-grade="<?= htmlspecialchars($health['grade'], ENT_QUOTES, 'UTF-8') ?>"
                        aria-label="CMDB Accuracy Score Gauge"
                    ></div>
                    <div class="flex-fill">
                        <div class="subheader">CMDB Accuracy Score</div>
                        <div class="d-flex align-items-baseline gap-2 mb-1">
                            <span class="h1 mb-0"><?= htmlspecialchars(number_format($health['score'], 1), ENT_QUOTES, 'UTF-8') ?></span>
                            <span class="text-secondary">/ 100</span>
                            <span class="badge <?= $healthGradeClass ?>">Grade <?= htmlspecialchars($health['grade'], ENT_QUOTES, 'UTF-8') ?></span>
                        </div>
                        <div class="d-flex flex-wrap align-items-center gap-2 mb-1">
                            <span class="badge <?= $trendBadgeClass ?>">
                                <i class="ti ti-trending-up me-1"></i><?= htmlspecialchars(ucfirst($health['trend']), ENT_QUOTES, 'UTF-8') ?>
                            </span>
                            <span class="text-secondary small">
                                Weighted Sync: <?= htmlspecialchars(number_format($health['weighted_sync_pct'], 1), ENT_QUOTES, 'UTF-8') ?>%
                            </span>
                        </div>
                        <div class="text-secondary small">
                            Penalties: Shadow IT -<?= htmlspecialchars((string) $health['penalties']['shadow_it'], ENT_QUOTES, 'UTF-8') ?>
                            &middot; Ghost -<?= htmlspecialchars((string) $health['penalties']['ghost_ci_decay'], ENT_QUOTES, 'UTF-8') ?>
                            &middot; Age -<?= htmlspecialchars((string) $health['penalties']['critical_drift_age'], ENT_QUOTES, 'UTF-8') ?>
                        </div>
                    </div>
                </div>
            </div>
        </div>
        <div class="col-lg-8">
            <div class="row row-cards h-100">
                <div class="col-sm-6 col-xl-3">
                    <div class="card cmdbdrift-kpi-card h-100">
                        <div class="card-body">
                            <div class="subheader">Shadow IT</div>
                            <div class="h1 mb-0 text-red"><?= (int) $counts[DriftFinding::TYPE_SHADOW_IT] ?></div>
                            <div class="text-secondary small">Observed live, absent from CMDB</div>
                        </div>
                    </div>
                </div>
                <div class="col-sm-6 col-xl-3">
                    <div class="card cmdbdrift-kpi-card h-100">
                        <div class="card-body">
                            <div class="subheader">Ghost CIs</div>
                            <div class="h1 mb-0 text-orange"><?= (int) $counts[DriftFinding::TYPE_GHOST_CI] ?></div>
                            <div class="text-secondary small">Active in CMDB, stale in telemetry</div>
                        </div>
                    </div>
                </div>
                <div class="col-sm-6 col-xl-3">
                    <div class="card cmdbdrift-kpi-card h-100">
                        <div class="card-body">
                            <div class="subheader">Attribute Drift</div>
                            <div class="h1 mb-0 text-yellow"><?= (int) $counts[DriftFinding::TYPE_ATTRIBUTE_DRIFT] ?></div>
                            <div class="text-secondary small">Diverged OS, RAM, CPU, IPs, or tags</div>
                        </div>
                    </div>
                </div>
                <div class="col-sm-6 col-xl-3">
                    <div class="card cmdbdrift-kpi-card h-100">
                        <div class="card-body">
                            <div class="subheader">In Sync</div>
                            <div class="h1 mb-0 text-green"><?= (int) $counts[DriftFinding::TYPE_IN_SYNC] ?></div>
                            <div class="text-secondary small">Matched cleanly with CMDB</div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <div class="card mb-3">
        <div class="card-header d-flex flex-wrap align-items-center justify-content-between gap-2">
            <div class="d-flex align-items-center gap-2">
                <h3 class="card-title mb-0">Drift &amp; Shadow IT Findings</h3>
                <button
                    type="button"
                    class="btn btn-sm btn-outline-azure"
                    id="cmdbdrift-batch-preview-btn"
                    disabled
                >
                    <i class="ti ti-checklist me-1"></i>Preview Batch (<span id="cmdbdrift-batch-count">0</span>)
                </button>
            </div>
            <div class="d-flex flex-wrap gap-2 cmdbdrift-filters">
                <select class="form-select form-select-sm w-auto" data-cmdbdrift-filter="type" aria-label="Filter by finding type">
                    <option value="">All types</option>
                    <option value="shadow_it">Shadow IT</option>
                    <option value="ghost_ci">Ghost CI</option>
                    <option value="attribute_drift">Attribute Drift</option>
                    <option value="in_sync">In Sync</option>
                </select>
                <select class="form-select form-select-sm w-auto" data-cmdbdrift-filter="severity" aria-label="Filter by severity">
                    <option value="">All severities</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                </select>
                <select class="form-select form-select-sm w-auto" data-cmdbdrift-filter="source" aria-label="Filter by source">
                    <option value="">All sources</option>
                    <option value="dynatrace">Dynatrace</option>
                    <option value="glpi-agent-rs">glpi-agent-rs</option>
                    <option value="glpi_cmdb">GLPI CMDB</option>
                </select>
                <select class="form-select form-select-sm w-auto" data-cmdbdrift-filter="status" aria-label="Filter by status">
                    <option value="">All statuses</option>
                    <option value="open">Open</option>
                    <option value="applied">Applied</option>
                    <option value="ignored">Ignored</option>
                </select>
            </div>
        </div>
        <div class="table-responsive">
            <table class="table table-vcenter card-table cmdbdrift-table">
                <thead>
                    <tr>
                        <th class="w-1">
                            <input
                                type="checkbox"
                                class="form-check-input"
                                id="cmdbdrift-select-all"
                                aria-label="Select all actionable findings"
                            >
                        </th>
                        <th>Hostname / CI</th>
                        <th>Type</th>
                        <th>Severity</th>
                        <th>Suggested Owner</th>
                        <th>Source</th>
                        <th>Status</th>
                        <th>Diff &amp; HITL Reconciliation</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($findings as $finding): ?>
                        <?php
                        $sevClass = match ($finding->severity) {
                            DriftFinding::SEVERITY_CRITICAL => 'bg-red-lt text-red',
                            DriftFinding::SEVERITY_HIGH     => 'bg-orange-lt text-orange',
                            DriftFinding::SEVERITY_MEDIUM   => 'bg-yellow-lt text-yellow',
                            default                         => 'bg-green-lt text-green',
                        };
                        $typeLabel = str_replace('_', ' ', ucfirst($finding->type));
                        $diffJson = htmlspecialchars((string) json_encode($finding->diffs, JSON_UNESCAPED_SLASHES), ENT_QUOTES, 'UTF-8');
                        $ownerInfo = $ownerAttributions[$finding->fingerprint] ?? null;
                        $defaultAction = $finding->proposals[0] ?? '';
                        ?>
                        <tr
                            data-cmdbdrift-row="1"
                            data-type="<?= htmlspecialchars($finding->type, ENT_QUOTES, 'UTF-8') ?>"
                            data-severity="<?= htmlspecialchars($finding->severity, ENT_QUOTES, 'UTF-8') ?>"
                            data-source="<?= htmlspecialchars($finding->source, ENT_QUOTES, 'UTF-8') ?>"
                            data-status="<?= htmlspecialchars($finding->status, ENT_QUOTES, 'UTF-8') ?>"
                        >
                            <td>
                                <?php if ($defaultAction !== ''): ?>
                                    <input
                                        type="checkbox"
                                        class="form-check-input"
                                        data-cmdbdrift-select="1"
                                        data-fingerprint="<?= htmlspecialchars($finding->fingerprint, ENT_QUOTES, 'UTF-8') ?>"
                                        data-hostname="<?= htmlspecialchars($finding->hostname, ENT_QUOTES, 'UTF-8') ?>"
                                        data-default-action="<?= htmlspecialchars($defaultAction, ENT_QUOTES, 'UTF-8') ?>"
                                        data-diffs="<?= $diffJson ?>"
                                        aria-label="Select <?= htmlspecialchars($finding->hostname, ENT_QUOTES, 'UTF-8') ?> for batch reconciliation"
                                    >
                                <?php endif; ?>
                            </td>
                            <td>
                                <div class="fw-semibold"><?= htmlspecialchars($finding->hostname, ENT_QUOTES, 'UTF-8') ?></div>
                                <div class="text-secondary small"><?= htmlspecialchars($finding->assetKey, ENT_QUOTES, 'UTF-8') ?></div>
                            </td>
                            <td>
                                <span class="badge bg-blue-lt text-blue"><?= htmlspecialchars($typeLabel, ENT_QUOTES, 'UTF-8') ?></span>
                            </td>
                            <td>
                                <span class="badge <?= $sevClass ?>"><?= htmlspecialchars(strtoupper($finding->severity), ENT_QUOTES, 'UTF-8') ?></span>
                            </td>
                            <td>
                                <?php if ($ownerInfo !== null): ?>
                                    <?php
                                    $confClass = match ($ownerInfo['confidence']) {
                                        OwnerAttributor::CONFIDENCE_HIGH   => 'bg-green-lt text-green',
                                        OwnerAttributor::CONFIDENCE_MEDIUM => 'bg-yellow-lt text-yellow',
                                        default                            => 'bg-secondary-lt text-secondary',
                                    };
                                    ?>
                                    <div class="d-flex flex-wrap align-items-center gap-1">
                                        <span class="badge bg-purple-lt text-purple">
                                            <i class="ti ti-users me-1"></i><?= htmlspecialchars($ownerInfo['suggested_group'], ENT_QUOTES, 'UTF-8') ?>
                                        </span>
                                        <span class="badge <?= $confClass ?>">
                                            <?= htmlspecialchars(strtoupper($ownerInfo['confidence']), ENT_QUOTES, 'UTF-8') ?>
                                        </span>
                                    </div>
                                    <div class="text-secondary small cmdbdrift-rationale" title="<?= htmlspecialchars($ownerInfo['rationale'], ENT_QUOTES, 'UTF-8') ?>">
                                        <?= htmlspecialchars($ownerInfo['rationale'], ENT_QUOTES, 'UTF-8') ?>
                                    </div>
                                <?php else: ?>
                                    <span class="text-secondary small">CMDB Managed</span>
                                <?php endif; ?>
                            </td>
                            <td><?= htmlspecialchars($finding->source, ENT_QUOTES, 'UTF-8') ?></td>
                            <td><span class="badge bg-secondary-lt"><?= htmlspecialchars($finding->status, ENT_QUOTES, 'UTF-8') ?></span></td>
                            <td>
                                <div class="d-flex flex-wrap align-items-center gap-2">
                                    <button
                                        type="button"
                                        class="btn btn-sm btn-outline-primary"
                                        data-cmdbdrift-diff-btn="1"
                                        data-hostname="<?= htmlspecialchars($finding->hostname, ENT_QUOTES, 'UTF-8') ?>"
                                        data-diffs="<?= $diffJson ?>"
                                    >
                                        <i class="ti ti-git-compare me-1"></i>View Diff
                                    </button>
                                    <?php foreach ($finding->proposals as $proposal): ?>
                                        <form method="post" class="d-inline-flex align-items-center gap-1 cmdbdrift-hitl-form">
                                            <input type="hidden" name="_glpi_csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">
                                            <input type="hidden" name="cmdbdrift_reconcile" value="1">
                                            <input type="hidden" name="fingerprint" value="<?= htmlspecialchars($finding->fingerprint, ENT_QUOTES, 'UTF-8') ?>">
                                            <input type="hidden" name="action" value="<?= htmlspecialchars($proposal, ENT_QUOTES, 'UTF-8') ?>">
                                            <input type="hidden" name="approved" value="1">
                                            <?php if ($proposal === DriftFinding::PROPOSAL_IGNORE_WITH_REASON): ?>
                                                <input type="text" name="reason" class="form-control form-control-sm cmdbdrift-reason-input" placeholder="Reason..." required>
                                            <?php endif; ?>
                                            <button type="submit" class="btn btn-sm btn-outline-secondary">
                                                <?= htmlspecialchars(str_replace('_', ' ', $proposal), ENT_QUOTES, 'UTF-8') ?>
                                            </button>
                                        </form>
                                    <?php endforeach; ?>
                                </div>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>

    <div class="card mb-3 cmdbdrift-batch-drawer<?= $plannedBatch === null ? ' d-none' : '' ?>" id="cmdbdrift-batch-drawer">
        <div class="card-header d-flex flex-wrap align-items-center justify-content-between gap-2">
            <div class="d-flex flex-wrap align-items-center gap-2">
                <h3 class="card-title mb-0">
                    <i class="ti ti-checklist me-2"></i>Batch HITL Reconciliation Dry-Run Preview
                </h3>
                <span class="badge bg-green-lt text-green">Zero Auto-Delete Enforced</span>
                <span class="badge bg-azure-lt text-azure">Rollback Snapshot Ready</span>
            </div>
            <button type="button" class="btn btn-sm btn-ghost-secondary" id="cmdbdrift-batch-close">Close</button>
        </div>
        <div class="card-body">
            <?php if ($plannedBatch !== null): ?>
                <div class="d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">
                    <div class="text-secondary small">
                        Batch <strong><?= htmlspecialchars($plannedBatch['batch_id'], ENT_QUOTES, 'UTF-8') ?></strong>
                        &middot; Snapshot <strong><?= htmlspecialchars($plannedBatch['rollback_snapshot']['snapshot_id'], ENT_QUOTES, 'UTF-8') ?></strong>
                        &middot; <?= (int) $plannedBatch['summary']['total_operations'] ?> operation(s)
                    </div>
                    <form method="post" class="d-inline-flex gap-2">
                        <input type="hidden" name="_glpi_csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">
                        <input type="hidden" name="cmdbdrift_batch_apply" value="1">
                        <input type="hidden" name="approval_token" value="<?= htmlspecialchars($plannedBatch['approval_token'], ENT_QUOTES, 'UTF-8') ?>">
                        <input type="hidden" name="batch_payload" value="<?= htmlspecialchars((string) json_encode($plannedBatch, JSON_UNESCAPED_SLASHES), ENT_QUOTES, 'UTF-8') ?>">
                        <button type="submit" class="btn btn-sm btn-success">
                            <i class="ti ti-check me-1"></i>Approve &amp; Apply Batch
                        </button>
                    </form>
                </div>
                <div class="table-responsive">
                    <table class="table table-sm table-bordered mb-0">
                        <thead>
                            <tr>
                                <th>Hostname</th>
                                <th>Action</th>
                                <th>Field</th>
                                <th>Before (CMDB)</th>
                                <th>After (Proposed)</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($plannedBatch['operations'] as $op): ?>
                                <?php foreach ($op['field_diffs'] as $diff): ?>
                                    <tr>
                                        <td class="fw-semibold"><?= htmlspecialchars((string) $op['hostname'], ENT_QUOTES, 'UTF-8') ?></td>
                                        <td><span class="badge bg-blue-lt text-blue"><?= htmlspecialchars((string) $op['action'], ENT_QUOTES, 'UTF-8') ?></span></td>
                                        <td><?= htmlspecialchars((string) $diff['field'], ENT_QUOTES, 'UTF-8') ?></td>
                                        <td><?= htmlspecialchars(is_array($diff['before']) ? (string) json_encode($diff['before']) : (string) ($diff['before'] ?? '—'), ENT_QUOTES, 'UTF-8') ?></td>
                                        <td><?= htmlspecialchars(is_array($diff['after']) ? (string) json_encode($diff['after']) : (string) ($diff['after'] ?? '—'), ENT_QUOTES, 'UTF-8') ?></td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php else: ?>
                <div class="table-responsive mb-3">
                    <table class="table table-sm table-bordered mb-0">
                        <thead>
                            <tr>
                                <th>Hostname</th>
                                <th>Proposed Action</th>
                                <th>Field Diffs Preview</th>
                            </tr>
                        </thead>
                        <tbody id="cmdbdrift-batch-preview-body"></tbody>
                    </table>
                </div>
                <form method="post" id="cmdbdrift-batch-plan-form" class="text-end">
                    <input type="hidden" name="_glpi_csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">
                    <input type="hidden" name="cmdbdrift_batch_plan" value="1">
                    <div id="cmdbdrift-batch-hidden-inputs"></div>
                    <button type="submit" class="btn btn-primary btn-sm">
                        <i class="ti ti-shield-check me-1"></i>Generate Signed Dry-Run Plan &amp; Rollback Snapshot
                    </button>
                </form>
            <?php endif; ?>
        </div>
    </div>

    <div class="card mb-3 d-none" id="cmdbdrift-diff-panel">
        <div class="card-header d-flex align-items-center justify-content-between">
            <h3 class="card-title mb-0">
                <i class="ti ti-git-compare me-2"></i>CMDB vs Live Diff: <span id="cmdbdrift-diff-title"></span>
            </h3>
            <button type="button" class="btn btn-sm btn-ghost-secondary" id="cmdbdrift-diff-close">Close</button>
        </div>
        <div class="card-body">
            <div class="table-responsive">
                <table class="table table-sm table-bordered mb-0">
                    <thead>
                        <tr>
                            <th>Attribute</th>
                            <th>GLPI CMDB</th>
                            <th>Live Discovery</th>
                        </tr>
                    </thead>
                    <tbody id="cmdbdrift-diff-body"></tbody>
                </table>
            </div>
        </div>
    </div>

    <?= ImpactTab::renderImpactCardHtml($impactPreview) ?>
</div>
<?php
if (class_exists('Html') && method_exists('Html', 'footer')) {
    \Html::footer();
}
