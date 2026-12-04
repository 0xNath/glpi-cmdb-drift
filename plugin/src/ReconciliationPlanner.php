<?php

declare(strict_types=1);

namespace GlpiPlugin\Cmdbdrift;

/**
 * Batch Human-in-the-Loop (HITL) Reconciliation Planner.
 *
 * Groups selected DriftFinding records into a reviewable dry-run reconciliation
 * batch with:
 * - Exact field-by-field before/after diff preview
 * - Strict zero auto-delete invariant (delete actions are unconditionally rejected)
 * - Tamper-evident approval token bound to the batch operations
 * - Rollback snapshot generated for every batch prior to execution
 */
final class ReconciliationPlanner
{
    public const STATUS_DRY_RUN = 'dry_run';
    public const STATUS_APPLIED = 'applied';

    public function __construct(
        private readonly string $tokenSecret = 'cmdbdrift-hitl-batch-v2',
    ) {
    }

    /**
     * Build a reviewable dry-run reconciliation batch for selected findings.
     *
     * @param list<array{finding: DriftFinding, action: string, reason?: string}> $selections
     * @return array{
     *     batch_id: string,
     *     status: string,
     *     planner: string,
     *     created_at: int,
     *     zero_delete_verified: bool,
     *     approval_token: string,
     *     summary: array{
     *         total_operations: int,
     *         create_ci: int,
     *         update_attributes: int,
     *         retire_ci: int,
     *         ignore_with_reason: int
     *     },
     *     operations: list<array<string, mixed>>,
     *     rollback_snapshot: array{
     *         snapshot_id: string,
     *         captured_at: int,
     *         items: list<array<string, mixed>>
     *     }
     * }
     * @throws \InvalidArgumentException|\DomainException
     */
    public function createBatch(array $selections, string $planner, ?int $now = null): array
    {
        $normalizedPlanner = trim($planner);
        if ($normalizedPlanner === '' || in_array(strtolower($normalizedPlanner), ['system', 'auto'], true)) {
            throw new \InvalidArgumentException('Batch reconciliation planning requires a named human planner.');
        }

        if ($selections === []) {
            throw new \InvalidArgumentException('Cannot create an empty reconciliation batch.');
        }

        $timestamp = $now ?? time();
        $operations = [];
        $rollbackItems = [];
        $seenFingerprints = [];

        $summary = [
            'total_operations'   => 0,
            'create_ci'          => 0,
            'update_attributes'  => 0,
            'retire_ci'          => 0,
            'ignore_with_reason' => 0,
        ];

        foreach ($selections as $idx => $entry) {
            $finding = $entry['finding'] ?? null;
            if (!$finding instanceof DriftFinding) {
                throw new \InvalidArgumentException(sprintf('Batch entry #%d is missing a valid DriftFinding.', $idx));
            }

            if (isset($seenFingerprints[$finding->fingerprint])) {
                continue;
            }
            $seenFingerprints[$finding->fingerprint] = true;

            $action = strtolower(trim((string) ($entry['action'] ?? '')));
            if ($action === 'delete_ci' || str_contains($action, 'delete')) {
                throw new \DomainException('Zero auto-delete invariant violated: delete actions are strictly forbidden.');
            }

            if (!in_array($action, $finding->proposals, true)) {
                throw new \InvalidArgumentException(sprintf(
                    'Action "%s" is not permitted for finding "%s" (type "%s").',
                    $action,
                    $finding->hostname,
                    $finding->type
                ));
            }

            $reason = trim((string) ($entry['reason'] ?? ''));
            if ($action === DriftFinding::PROPOSAL_IGNORE_WITH_REASON && $reason === '') {
                throw new \InvalidArgumentException(sprintf(
                    'A non-empty reason is required for ignore_with_reason on "%s".',
                    $finding->hostname
                ));
            }

            $fieldDiffs = $this->buildFieldDiffs($finding, $action, $reason);

            $operations[] = [
                'fingerprint'   => $finding->fingerprint,
                'finding_type'  => $finding->type,
                'severity'      => $finding->severity,
                'source'        => $finding->source,
                'asset_key'     => $finding->assetKey,
                'hostname'      => $finding->hostname,
                'cmdb_itemtype' => $finding->cmdbItemtype,
                'cmdb_id'       => $finding->cmdbId,
                'status'        => $finding->status,
                'proposals'     => $finding->proposals,
                'action'        => $action,
                'reason'        => $reason,
                'field_diffs'   => $fieldDiffs,
            ];

            $rollbackItems[] = [
                'fingerprint'     => $finding->fingerprint,
                'hostname'        => $finding->hostname,
                'cmdb_itemtype'   => $finding->cmdbItemtype,
                'cmdb_id'         => $finding->cmdbId,
                'previous_status' => $finding->status,
                'rollback_action' => $action === DriftFinding::PROPOSAL_CREATE_CI
                    ? 'mark_created_ci_retired'
                    : 'restore_previous_fields',
                'previous_fields' => $this->extractBeforeValues($fieldDiffs),
            ];

            $summary['total_operations']++;
            if (array_key_exists($action, $summary)) {
                $summary[$action]++;
            }
        }

        $canonicalOps = (string) json_encode($operations, JSON_UNESCAPED_SLASHES);
        $batchId = 'batch-' . substr(hash('sha256', $normalizedPlanner . '|' . $timestamp . '|' . $canonicalOps), 0, 16);
        $approvalToken = $this->computeApprovalToken($batchId, $operations);

        return [
            'batch_id'             => $batchId,
            'status'               => self::STATUS_DRY_RUN,
            'planner'              => $normalizedPlanner,
            'created_at'           => $timestamp,
            'zero_delete_verified' => true,
            'approval_token'       => $approvalToken,
            'summary'              => $summary,
            'operations'           => $operations,
            'rollback_snapshot'    => [
                'snapshot_id' => 'snap-' . substr(hash('sha256', $batchId . '|rollback|' . $timestamp), 0, 16),
                'captured_at' => $timestamp,
                'items'       => $rollbackItems,
            ],
        ];
    }

    /**
     * Verify that an approval token matches the batch's immutable operation payload.
     *
     * @param array<string, mixed> $batch
     */
    public function verifyApprovalToken(array $batch, string $providedToken): bool
    {
        $batchId = (string) ($batch['batch_id'] ?? '');
        $operations = isset($batch['operations']) && is_array($batch['operations']) ? $batch['operations'] : [];
        if ($batchId === '' || $operations === [] || trim($providedToken) === '') {
            return false;
        }

        $expected = $this->computeApprovalToken($batchId, $operations);

        return hash_equals($expected, trim($providedToken));
    }

    /**
     * Execute a previously planned dry-run batch after explicit human approval.
     *
     * @param array<string, mixed> $batch
     * @return array{
     *     batch_id: string,
     *     status: string,
     *     approver: string,
     *     applied_at: int,
     *     applied_count: int,
     *     decisions: list<array<string, mixed>>,
     *     rollback_snapshot: array<string, mixed>
     * }
     * @throws \InvalidArgumentException|\DomainException
     */
    public function applyBatch(
        array $batch,
        string $approver,
        string $approvalToken,
        ?DriftEngine $engine = null,
        ?int $now = null,
    ): array {
        $normalizedApprover = trim($approver);
        if ($normalizedApprover === '' || in_array(strtolower($normalizedApprover), ['system', 'auto'], true)) {
            throw new \InvalidArgumentException('Batch execution requires a named human approver.');
        }

        if (($batch['status'] ?? '') !== self::STATUS_DRY_RUN) {
            throw new \DomainException('Only dry_run batches can be applied.');
        }

        if (!$this->verifyApprovalToken($batch, $approvalToken)) {
            throw new \DomainException('Invalid or mismatched batch approval token; review the dry-run plan before applying.');
        }

        $operations = isset($batch['operations']) && is_array($batch['operations']) ? $batch['operations'] : [];
        if ($operations === []) {
            throw new \InvalidArgumentException('Batch contains no operations to apply.');
        }

        $driftEngine = $engine ?? new DriftEngine();
        $appliedAt = $now ?? time();
        $decisions = [];

        foreach ($operations as $op) {
            if (!is_array($op)) {
                continue;
            }
            $action = strtolower(trim((string) ($op['action'] ?? '')));
            if ($action === 'delete_ci' || str_contains($action, 'delete')) {
                throw new \DomainException('Zero auto-delete invariant violated during batch execution.');
            }

            /** @var list<string> $proposals */
            $proposals = isset($op['proposals']) && is_array($op['proposals'])
                ? array_values(array_map('strval', $op['proposals']))
                : [];

            $finding = new DriftFinding(
                type: (string) ($op['finding_type'] ?? DriftFinding::TYPE_ATTRIBUTE_DRIFT),
                severity: (string) ($op['severity'] ?? DriftFinding::SEVERITY_MEDIUM),
                fingerprint: (string) ($op['fingerprint'] ?? ''),
                source: (string) ($op['source'] ?? NormalizedAsset::SOURCE_CMDB),
                assetKey: (string) ($op['asset_key'] ?? ''),
                hostname: (string) ($op['hostname'] ?? ''),
                cmdbItemtype: isset($op['cmdb_itemtype']) ? (string) $op['cmdb_itemtype'] : null,
                cmdbId: isset($op['cmdb_id']) ? (int) $op['cmdb_id'] : null,
                diffs: [],
                proposals: $proposals,
                status: (string) ($op['status'] ?? DriftFinding::STATUS_OPEN),
            );

            $decisions[] = $driftEngine->applyReconciliation($finding, $action, $normalizedApprover, [
                'approved'   => true,
                'reason'     => (string) ($op['reason'] ?? ''),
                'applied_at' => $appliedAt,
            ]);
        }

        /** @var array<string, mixed> $rollback */
        $rollback = isset($batch['rollback_snapshot']) && is_array($batch['rollback_snapshot'])
            ? $batch['rollback_snapshot']
            : [];

        return [
            'batch_id'          => (string) ($batch['batch_id'] ?? ''),
            'status'            => self::STATUS_APPLIED,
            'approver'          => $normalizedApprover,
            'applied_at'        => $appliedAt,
            'applied_count'     => count($decisions),
            'decisions'         => $decisions,
            'rollback_snapshot' => $rollback,
        ];
    }

    /**
     * @param list<array<string, mixed>> $operations
     */
    private function computeApprovalToken(string $batchId, array $operations): string
    {
        $canonical = $batchId . '|' . (string) json_encode($operations, JSON_UNESCAPED_SLASHES);
        return hash_hmac('sha256', $canonical, $this->tokenSecret);
    }

    /**
     * @return list<array{field: string, before: mixed, after: mixed}>
     */
    private function buildFieldDiffs(DriftFinding $finding, string $action, string $reason): array
    {
        if ($action === DriftFinding::PROPOSAL_IGNORE_WITH_REASON) {
            return [
                ['field' => 'finding_status', 'before' => $finding->status, 'after' => DriftFinding::STATUS_IGNORED],
                ['field' => 'ignore_reason', 'before' => null, 'after' => $reason],
            ];
        }

        if ($action === DriftFinding::PROPOSAL_RETIRE_CI) {
            $currentStatus = $finding->diffs['live_presence']['cmdb'] ?? 'active';
            return [
                ['field' => 'status', 'before' => $currentStatus, 'after' => 'retired'],
            ];
        }

        if ($action === DriftFinding::PROPOSAL_CREATE_CI) {
            $live = isset($finding->diffs['cmdb_presence']['live']) && is_array($finding->diffs['cmdb_presence']['live'])
                ? $finding->diffs['cmdb_presence']['live']
                : [];
            $fields = ['hostname', 'fqdn', 'os_name', 'os_version', 'cpu_cores', 'ram_mb', 'ip_addresses', 'environment'];
            $result = [
                ['field' => 'cmdb_record', 'before' => null, 'after' => 'create'],
            ];
            foreach ($fields as $field) {
                if (array_key_exists($field, $live) && $live[$field] !== null && $live[$field] !== '' && $live[$field] !== []) {
                    $result[] = [
                        'field'  => $field,
                        'before' => null,
                        'after'  => $live[$field],
                    ];
                }
            }
            return $result;
        }

        // update_attributes
        $result = [];
        foreach ($finding->diffs as $field => $pair) {
            $result[] = [
                'field'  => (string) $field,
                'before' => $pair['cmdb'] ?? null,
                'after'  => $pair['live'] ?? null,
            ];
        }

        return $result;
    }

    /**
     * @param list<array{field: string, before: mixed, after: mixed}> $fieldDiffs
     * @return array<string, mixed>
     */
    private function extractBeforeValues(array $fieldDiffs): array
    {
        $before = [];
        foreach ($fieldDiffs as $diff) {
            $before[$diff['field']] = $diff['before'];
        }
        return $before;
    }
}
