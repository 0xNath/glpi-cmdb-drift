<?php

declare(strict_types=1);

namespace GlpiPlugin\Cmdbdrift;

/**
 * CMDB vs live discovery drift & Shadow IT detection engine with
 * human-in-the-loop (HITL) reconciliation safeguards.
 */
final class DriftEngine
{
    /** @var list<string> */
    private const RETIRED_STATUSES = [
        'retired',
        'decommissioned',
        'disposed',
        'archived',
        'deleted',
    ];

    /** @var list<int> */
    private const SENSITIVE_PORTS = [
        22,    // SSH
        23,    // Telnet
        3306,  // MySQL
        3389,  // RDP
        5432,  // PostgreSQL
        6379,  // Redis
        9200,  // Elasticsearch
        27017, // MongoDB
    ];

    /** @var list<string> */
    private readonly array $ignoreFields;

    /**
     * @param int          $freshnessWindowHours Live asset must be seen within this window to be flagged as Shadow IT.
     * @param int          $staleThresholdDays   Active CMDB CI unseen beyond this threshold is flagged as Ghost CI.
     * @param list<string> $ignoreFields         Attribute names to ignore when detecting attribute_drift.
     */
    public function __construct(
        private readonly int $freshnessWindowHours = 24,
        private readonly int $staleThresholdDays = 14,
        array $ignoreFields = [],
    ) {
        $this->ignoreFields = array_values(array_unique(array_map(
            static fn (string $f): string => strtolower(trim($f)),
            $ignoreFields
        )));
    }

    /**
     * Compare CMDB assets against live discovered assets and return deduplicated findings.
     *
     * @param list<NormalizedAsset> $cmdbAssets
     * @param list<NormalizedAsset> $liveAssets
     * @return list<DriftFinding>
     */
    public function analyze(array $cmdbAssets, array $liveAssets, ?int $now = null): array
    {
        $referenceNow = $now ?? time();
        $freshnessCutoff = $referenceNow - ($this->freshnessWindowHours * 3600);
        $staleCutoff = $referenceNow - ($this->staleThresholdDays * 86400);

        // Index CMDB assets by deterministic match keys.
        /** @var array<string, int> $cmdbKeyIndex */
        $cmdbKeyIndex = [];
        /** @var array<string, list<int>> $cmdbIpIndex */
        $cmdbIpIndex = [];

        foreach ($cmdbAssets as $idx => $cmdbAsset) {
            foreach ($cmdbAsset->matchKeys() as $key) {
                if (!isset($cmdbKeyIndex[$key])) {
                    $cmdbKeyIndex[$key] = $idx;
                }
            }
            foreach ($cmdbAsset->ipAddresses as $ip) {
                $cmdbIpIndex[$ip][] = $idx;
            }
        }

        /** @var array<int, bool> $matchedCmdbIndices */
        $matchedCmdbIndices = [];
        /** @var array<string, DriftFinding> $findingsByFingerprint */
        $findingsByFingerprint = [];

        foreach ($liveAssets as $liveAsset) {
            $cmdbIdx = $this->findMatchingCmdbIndex($liveAsset, $cmdbKeyIndex, $cmdbIpIndex);

            if ($cmdbIdx === null) {
                // Only flag as shadow_it if observed within freshness window.
                $lastSeen = $liveAsset->lastSeenAt ?? $referenceNow;
                if ($lastSeen < $freshnessCutoff) {
                    continue;
                }

                $assetKey = $liveAsset->assetKey();
                $fingerprint = DriftFinding::computeFingerprint($assetKey, DriftFinding::TYPE_SHADOW_IT);
                $severity = $this->calculateSeverity(DriftFinding::TYPE_SHADOW_IT, $liveAsset, null, []);

                $findingsByFingerprint[$fingerprint] = new DriftFinding(
                    type: DriftFinding::TYPE_SHADOW_IT,
                    severity: $severity,
                    fingerprint: $fingerprint,
                    source: $liveAsset->source,
                    assetKey: $assetKey,
                    hostname: $liveAsset->hostname,
                    cmdbItemtype: null,
                    cmdbId: null,
                    diffs: [
                        'cmdb_presence' => [
                            'cmdb' => null,
                            'live' => $liveAsset->toArray(),
                        ],
                    ],
                    proposals: [
                        DriftFinding::PROPOSAL_CREATE_CI,
                        DriftFinding::PROPOSAL_IGNORE_WITH_REASON,
                    ],
                    status: DriftFinding::STATUS_OPEN,
                    detectedAt: $referenceNow,
                    metadata: [
                        'environment' => $liveAsset->canonicalEnvironment(),
                        'open_ports'  => $liveAsset->openPorts,
                        'tags'        => $liveAsset->tags,
                    ],
                );
                continue;
            }

            $matchedCmdbIndices[$cmdbIdx] = true;
            $cmdbAsset = $cmdbAssets[$cmdbIdx];
            $diffs = $this->computeAttributeDiffs($cmdbAsset, $liveAsset);

            if ($diffs !== []) {
                $assetKey = $cmdbAsset->assetKey();
                $fingerprint = DriftFinding::computeFingerprint(
                    $assetKey,
                    DriftFinding::TYPE_ATTRIBUTE_DRIFT,
                    array_keys($diffs)
                );
                $severity = $this->calculateSeverity(
                    DriftFinding::TYPE_ATTRIBUTE_DRIFT,
                    $liveAsset,
                    $cmdbAsset,
                    $diffs
                );

                $findingsByFingerprint[$fingerprint] = new DriftFinding(
                    type: DriftFinding::TYPE_ATTRIBUTE_DRIFT,
                    severity: $severity,
                    fingerprint: $fingerprint,
                    source: $liveAsset->source,
                    assetKey: $assetKey,
                    hostname: $cmdbAsset->hostname,
                    cmdbItemtype: $cmdbAsset->cmdbItemtype,
                    cmdbId: $cmdbAsset->cmdbId,
                    diffs: $diffs,
                    proposals: [
                        DriftFinding::PROPOSAL_UPDATE_ATTRIBUTES,
                        DriftFinding::PROPOSAL_IGNORE_WITH_REASON,
                    ],
                    status: DriftFinding::STATUS_OPEN,
                    detectedAt: $referenceNow,
                    metadata: [
                        'environment' => $liveAsset->canonicalEnvironment() ?? $cmdbAsset->canonicalEnvironment(),
                        'drifted_fields' => array_keys($diffs),
                    ],
                );
            } else {
                $assetKey = $cmdbAsset->assetKey();
                $fingerprint = DriftFinding::computeFingerprint($assetKey, DriftFinding::TYPE_IN_SYNC);

                $findingsByFingerprint[$fingerprint] = new DriftFinding(
                    type: DriftFinding::TYPE_IN_SYNC,
                    severity: DriftFinding::SEVERITY_LOW,
                    fingerprint: $fingerprint,
                    source: $liveAsset->source,
                    assetKey: $assetKey,
                    hostname: $cmdbAsset->hostname,
                    cmdbItemtype: $cmdbAsset->cmdbItemtype,
                    cmdbId: $cmdbAsset->cmdbId,
                    diffs: [],
                    proposals: [],
                    status: DriftFinding::STATUS_OPEN,
                    detectedAt: $referenceNow,
                    metadata: [
                        'environment' => $liveAsset->canonicalEnvironment() ?? $cmdbAsset->canonicalEnvironment(),
                    ],
                );
            }
        }

        // Detect Ghost CIs: active in CMDB, not matched in live sources, stale beyond threshold.
        foreach ($cmdbAssets as $idx => $cmdbAsset) {
            if (isset($matchedCmdbIndices[$idx])) {
                continue;
            }

            if ($this->isRetiredStatus($cmdbAsset->status)) {
                continue;
            }

            $lastSeen = $cmdbAsset->lastSeenAt;
            if ($lastSeen !== null && $lastSeen >= $staleCutoff) {
                continue;
            }

            $assetKey = $cmdbAsset->assetKey();
            $fingerprint = DriftFinding::computeFingerprint($assetKey, DriftFinding::TYPE_GHOST_CI);
            $severity = $this->calculateSeverity(DriftFinding::TYPE_GHOST_CI, null, $cmdbAsset, []);

            $findingsByFingerprint[$fingerprint] = new DriftFinding(
                type: DriftFinding::TYPE_GHOST_CI,
                severity: $severity,
                fingerprint: $fingerprint,
                source: NormalizedAsset::SOURCE_CMDB,
                assetKey: $assetKey,
                hostname: $cmdbAsset->hostname,
                cmdbItemtype: $cmdbAsset->cmdbItemtype,
                cmdbId: $cmdbAsset->cmdbId,
                diffs: [
                    'live_presence' => [
                        'cmdb' => $cmdbAsset->status,
                        'live' => null,
                    ],
                ],
                proposals: [
                    DriftFinding::PROPOSAL_RETIRE_CI,
                    DriftFinding::PROPOSAL_IGNORE_WITH_REASON,
                ],
                status: DriftFinding::STATUS_OPEN,
                detectedAt: $referenceNow,
                metadata: [
                    'environment'  => $cmdbAsset->canonicalEnvironment(),
                    'last_seen_at' => $cmdbAsset->lastSeenAt,
                ],
            );
        }

        return array_values($findingsByFingerprint);
    }

    /**
     * Validate and record a human-in-the-loop (HITL) reconciliation decision.
     *
     * Safeguards:
     * - Never permits blind auto-delete (`delete_ci` is rejected).
     * - Requires explicit human approver identity and `approved === true`.
     * - Requires action to be one of the finding's allowed proposals.
     * - Requires non-empty `reason` for `ignore_with_reason`.
     *
     * @param array<string, mixed> $context Must include ['approved' => true, 'reason' => '...']
     * @return array<string, mixed>
     * @throws \InvalidArgumentException|\DomainException
     */
    public function applyReconciliation(
        DriftFinding $finding,
        string $action,
        string $approver,
        array $context = [],
    ): array {
        $normalizedAction = strtolower(trim($action));
        $normalizedApprover = trim($approver);

        if ($normalizedAction === 'delete_ci' || str_contains($normalizedAction, 'delete')) {
            throw new \DomainException('Blind CI deletion is forbidden; use retire_ci with human approval instead.');
        }

        if ($normalizedApprover === '' || strtolower($normalizedApprover) === 'system' || strtolower($normalizedApprover) === 'auto') {
            throw new \InvalidArgumentException('Reconciliation requires a named human approver.');
        }

        if (($context['approved'] ?? false) !== true) {
            throw new \DomainException('Human-in-the-loop approval (approved === true) is required before mutating CMDB.');
        }

        if (!in_array($normalizedAction, $finding->proposals, true)) {
            throw new \InvalidArgumentException(sprintf(
                'Action "%s" is not an allowed reconciliation proposal for finding type "%s".',
                $normalizedAction,
                $finding->type
            ));
        }

        $reason = trim((string) ($context['reason'] ?? ''));
        if ($normalizedAction === DriftFinding::PROPOSAL_IGNORE_WITH_REASON && $reason === '') {
            throw new \InvalidArgumentException('A non-empty reason is required for ignore_with_reason.');
        }

        return [
            'fingerprint'   => $finding->fingerprint,
            'finding_type'  => $finding->type,
            'action'        => $normalizedAction,
            'approver'      => $normalizedApprover,
            'approved'      => true,
            'reason'        => $reason,
            'cmdb_itemtype' => $finding->cmdbItemtype,
            'cmdb_id'       => $finding->cmdbId,
            'hostname'      => $finding->hostname,
            'new_status'    => $normalizedAction === DriftFinding::PROPOSAL_IGNORE_WITH_REASON
                ? DriftFinding::STATUS_IGNORED
                : DriftFinding::STATUS_APPLIED,
            'applied_at'    => (int) ($context['applied_at'] ?? time()),
        ];
    }

    /**
     * @param array<string, int>       $cmdbKeyIndex
     * @param array<string, list<int>> $cmdbIpIndex
     */
    private function findMatchingCmdbIndex(
        NormalizedAsset $liveAsset,
        array $cmdbKeyIndex,
        array $cmdbIpIndex,
    ): ?int {
        foreach ($liveAsset->matchKeys() as $key) {
            if (isset($cmdbKeyIndex[$key])) {
                return $cmdbKeyIndex[$key];
            }
        }

        // Unique primary IP fallback.
        foreach ($liveAsset->ipAddresses as $ip) {
            if (isset($cmdbIpIndex[$ip]) && count($cmdbIpIndex[$ip]) === 1) {
                return $cmdbIpIndex[$ip][0];
            }
        }

        return null;
    }

    /**
     * Compare tracked attributes between CMDB and live asset, honoring ignoreFields.
     *
     * @return array<string, array{cmdb: mixed, live: mixed}>
     */
    private function computeAttributeDiffs(NormalizedAsset $cmdb, NormalizedAsset $live): array
    {
        $diffs = [];

        $checks = [
            'hostname'          => [$cmdb->canonicalHostname(), $live->canonicalHostname()],
            'fqdn'              => [$cmdb->canonicalFqdn(), $live->canonicalFqdn()],
            'os_version'        => [self::normalizeScalar($cmdb->osVersion), self::normalizeScalar($live->osVersion)],
            'ram_mb'            => [$cmdb->ramMb, $live->ramMb],
            'cpu_cores'         => [$cmdb->cpuCores, $live->cpuCores],
            'ip_addresses'      => [$cmdb->ipAddresses, $live->ipAddresses],
            'environment'       => [$cmdb->canonicalEnvironment(), $live->canonicalEnvironment()],
            'software_versions' => [$cmdb->softwareVersions, $live->softwareVersions],
        ];

        foreach ($checks as $field => [$cmdbVal, $liveVal]) {
            if (in_array($field, $this->ignoreFields, true)) {
                continue;
            }

            // Skip comparison when live source did not report the field at all.
            if ($liveVal === null || $liveVal === '' || $liveVal === []) {
                continue;
            }

            if ($cmdbVal !== $liveVal) {
                $diffs[$field] = [
                    'cmdb' => $cmdbVal,
                    'live' => $liveVal,
                ];
            }
        }

        return $diffs;
    }

    /**
     * Calculate deterministic severity based on drift type, production status, exposure, and criticality.
     *
     * @param array<string, array{cmdb: mixed, live: mixed}> $diffs
     */
    private function calculateSeverity(
        string $type,
        ?NormalizedAsset $live,
        ?NormalizedAsset $cmdb,
        array $diffs,
    ): string {
        $score = match ($type) {
            DriftFinding::TYPE_SHADOW_IT       => 50,
            DriftFinding::TYPE_GHOST_CI        => 35,
            DriftFinding::TYPE_ATTRIBUTE_DRIFT => 25,
            default                            => 0,
        };

        $isProd = ($live !== null && $live->isProduction()) || ($cmdb !== null && $cmdb->isProduction());
        if ($isProd) {
            $score += 25;
        }

        $criticality = strtolower((string) ($live?->criticality ?? $cmdb?->criticality ?? ''));
        if (in_array($criticality, ['tier0', 'tier1', 'critical', 'high'], true)) {
            $score += 20;
        } elseif (in_array($criticality, ['tier2', 'medium'], true)) {
            $score += 10;
        }

        if ($live !== null) {
            $hasSensitivePort = array_intersect($live->openPorts, self::SENSITIVE_PORTS) !== [];
            if ($hasSensitivePort) {
                $score += 20;
            }
            foreach ($live->tags as $tag) {
                if (in_array($tag, ['internet-facing', 'public', 'dmz', 'external'], true)) {
                    $score += 20;
                    break;
                }
            }
        }

        if ($type === DriftFinding::TYPE_ATTRIBUTE_DRIFT && count($diffs) >= 3) {
            $score += 15;
        }

        return match (true) {
            $score >= 85 => DriftFinding::SEVERITY_CRITICAL,
            $score >= 60 => DriftFinding::SEVERITY_HIGH,
            $score >= 35 => DriftFinding::SEVERITY_MEDIUM,
            default      => DriftFinding::SEVERITY_LOW,
        };
    }

    private function isRetiredStatus(string $status): bool
    {
        return in_array(strtolower(trim($status)), self::RETIRED_STATUSES, true);
    }

    private static function normalizeScalar(?string $value): ?string
    {
        if ($value === null) {
            return null;
        }
        $trimmed = trim($value);
        return $trimmed === '' ? null : strtolower($trimmed);
    }
}
