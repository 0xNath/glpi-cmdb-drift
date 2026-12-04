<?php

declare(strict_types=1);

namespace GlpiPlugin\Cmdbdrift;

/**
 * Deterministic CMDB Health & Drift Compliance Scorer.
 *
 * Computes a 0-100 CMDB Accuracy Score per entity and globally from
 * DriftFinding records, accounting for:
 * - Production & criticality-weighted in-sync ratio
 * - Shadow IT penalty (untracked live assets)
 * - Ghost CI decay (stale CMDB records unseen in live telemetry)
 * - Unresolved critical drift age penalty
 * - Trend delta vs previous score (improving / stable / degrading)
 */
final class HealthScorer
{
    public const TREND_IMPROVING = 'improving';
    public const TREND_STABLE = 'stable';
    public const TREND_DEGRADING = 'degrading';

    public const DEFAULT_TREND_THRESHOLD = 1.0;

    public function __construct(
        private readonly float $trendThreshold = self::DEFAULT_TREND_THRESHOLD,
        private readonly int $staleThresholdDays = 14,
    ) {
    }

    /**
     * Compute global CMDB Accuracy Score from a list of findings.
     *
     * @param list<DriftFinding> $findings
     * @return array{
     *     score: float,
     *     grade: string,
     *     trend: string,
     *     trend_delta: float,
     *     total_assets: int,
     *     in_sync_count: int,
     *     shadow_it_count: int,
     *     ghost_ci_count: int,
     *     drift_count: int,
     *     weighted_sync_pct: float,
     *     penalties: array{
     *         shadow_it: float,
     *         ghost_ci_decay: float,
     *         critical_drift_age: float,
     *         total: float
     *     }
     * }
     */
    public function score(array $findings, ?float $previousScore = null, ?int $now = null): array
    {
        $referenceNow = $now ?? time();
        $totalAssets = count($findings);

        if ($totalAssets === 0) {
            return $this->buildResult(
                score: 100.0,
                previousScore: $previousScore,
                totalAssets: 0,
                inSyncCount: 0,
                shadowItCount: 0,
                ghostCiCount: 0,
                driftCount: 0,
                weightedSyncPct: 100.0,
                shadowPenalty: 0.0,
                ghostDecay: 0.0,
                criticalAgePenalty: 0.0,
            );
        }

        $totalWeight = 0.0;
        $inSyncWeight = 0.0;
        $inSyncCount = 0;
        $shadowItCount = 0;
        $ghostCiCount = 0;
        $driftCount = 0;

        $shadowPenalty = 0.0;
        $ghostDecay = 0.0;
        $criticalAgePenalty = 0.0;

        foreach ($findings as $finding) {
            $weight = $this->computeWeight($finding);
            $totalWeight += $weight;

            $isOpen = $finding->status === DriftFinding::STATUS_OPEN;

            if ($finding->type === DriftFinding::TYPE_IN_SYNC || !$isOpen) {
                $inSyncCount++;
                $inSyncWeight += $weight;
                continue;
            }

            if ($finding->type === DriftFinding::TYPE_SHADOW_IT) {
                $shadowItCount++;
                $penalty = 5.0;
                if ($this->isProductionFinding($finding)) {
                    $penalty += 3.0;
                }
                if (in_array($finding->severity, [DriftFinding::SEVERITY_CRITICAL, DriftFinding::SEVERITY_HIGH], true)) {
                    $penalty += 2.0;
                }
                $shadowPenalty += $penalty;
            } elseif ($finding->type === DriftFinding::TYPE_GHOST_CI) {
                $ghostCiCount++;
                $baseGhost = 2.5;
                $lastSeenAt = isset($finding->metadata['last_seen_at']) && is_numeric($finding->metadata['last_seen_at'])
                    ? (int) $finding->metadata['last_seen_at']
                    : null;

                $extraDecay = 0.0;
                if ($lastSeenAt !== null && $lastSeenAt > 0 && $referenceNow > $lastSeenAt) {
                    $daysUnseen = ($referenceNow - $lastSeenAt) / 86400.0;
                    $daysOverThreshold = max(0.0, $daysUnseen - (float) $this->staleThresholdDays);
                    $extraDecay = min(5.0, $daysOverThreshold * 0.25);
                }
                $ghostDecay += $baseGhost + $extraDecay;
            } elseif ($finding->type === DriftFinding::TYPE_ATTRIBUTE_DRIFT) {
                $driftCount++;
            }

            // Unresolved critical drift age penalty (applies to any open critical finding).
            if ($finding->severity === DriftFinding::SEVERITY_CRITICAL && $finding->detectedAt > 0 && $referenceNow > $finding->detectedAt) {
                $ageDays = ($referenceNow - $finding->detectedAt) / 86400.0;
                if ($ageDays >= 1.0) {
                    $criticalAgePenalty += min(10.0, floor($ageDays) * 1.5);
                }
            }
        }

        $weightedSyncPct = $totalWeight > 0.0
            ? ($inSyncWeight / $totalWeight) * 100.0
            : 100.0;

        // Cap individual penalty buckets so score remains informative and bounded.
        $shadowPenalty = round(min(40.0, $shadowPenalty), 2);
        $ghostDecay = round(min(25.0, $ghostDecay), 2);
        $criticalAgePenalty = round(min(25.0, $criticalAgePenalty), 2);
        $totalPenalty = $shadowPenalty + $ghostDecay + $criticalAgePenalty;

        $rawScore = max(0.0, min(100.0, $weightedSyncPct - $totalPenalty));

        return $this->buildResult(
            score: round($rawScore, 1),
            previousScore: $previousScore,
            totalAssets: $totalAssets,
            inSyncCount: $inSyncCount,
            shadowItCount: $shadowItCount,
            ghostCiCount: $ghostCiCount,
            driftCount: $driftCount,
            weightedSyncPct: round($weightedSyncPct, 1),
            shadowPenalty: $shadowPenalty,
            ghostDecay: $ghostDecay,
            criticalAgePenalty: $criticalAgePenalty,
        );
    }

    /**
     * Compute CMDB Accuracy Score both globally and partitioned by GLPI entity.
     *
     * @param list<DriftFinding>    $findings
     * @param array<string, float>  $previousEntityScores Map of entity name => previous score (use 'global' for overall)
     * @return array{
     *     global: array<string, mixed>,
     *     entities: array<string, array<string, mixed>>
     * }
     */
    public function scoreByEntity(array $findings, array $previousEntityScores = [], ?int $now = null): array
    {
        $referenceNow = $now ?? time();

        /** @var array<string, list<DriftFinding>> $grouped */
        $grouped = [];
        foreach ($findings as $finding) {
            $entity = trim((string) ($finding->metadata['entity'] ?? 'Root Entity'));
            if ($entity === '') {
                $entity = 'Root Entity';
            }
            $grouped[$entity][] = $finding;
        }
        ksort($grouped);

        $entityScores = [];
        foreach ($grouped as $entityName => $entityFindings) {
            $prev = array_key_exists($entityName, $previousEntityScores)
                ? (float) $previousEntityScores[$entityName]
                : null;
            $entityScores[$entityName] = $this->score($entityFindings, $prev, $referenceNow);
        }

        $globalPrev = array_key_exists('global', $previousEntityScores)
            ? (float) $previousEntityScores['global']
            : null;

        return [
            'global'   => $this->score($findings, $globalPrev, $referenceNow),
            'entities' => $entityScores,
        ];
    }

    /**
     * Map numeric 0-100 score to a compliance letter grade.
     */
    public static function gradeForScore(float $score): string
    {
        return match (true) {
            $score >= 90.0 => 'A',
            $score >= 75.0 => 'B',
            $score >= 60.0 => 'C',
            $score >= 40.0 => 'D',
            default        => 'F',
        };
    }

    private function computeWeight(DriftFinding $finding): float
    {
        $weight = $this->isProductionFinding($finding) ? 2.0 : 1.0;

        $criticality = strtolower(trim((string) ($finding->metadata['criticality'] ?? '')));
        if (in_array($criticality, ['tier0', 'critical'], true)) {
            $weight += 1.5;
        } elseif (in_array($criticality, ['tier1', 'high'], true)) {
            $weight += 1.0;
        } elseif (in_array($criticality, ['tier2', 'medium'], true)) {
            $weight += 0.5;
        }

        return $weight;
    }

    private function isProductionFinding(DriftFinding $finding): bool
    {
        $env = strtolower(trim((string) ($finding->metadata['environment'] ?? '')));
        return in_array($env, ['prod', 'production'], true);
    }

    /**
     * @return array{
     *     score: float,
     *     grade: string,
     *     trend: string,
     *     trend_delta: float,
     *     total_assets: int,
     *     in_sync_count: int,
     *     shadow_it_count: int,
     *     ghost_ci_count: int,
     *     drift_count: int,
     *     weighted_sync_pct: float,
     *     penalties: array{
     *         shadow_it: float,
     *         ghost_ci_decay: float,
     *         critical_drift_age: float,
     *         total: float
     *     }
     * }
     */
    private function buildResult(
        float $score,
        ?float $previousScore,
        int $totalAssets,
        int $inSyncCount,
        int $shadowItCount,
        int $ghostCiCount,
        int $driftCount,
        float $weightedSyncPct,
        float $shadowPenalty,
        float $ghostDecay,
        float $criticalAgePenalty,
    ): array {
        $delta = 0.0;
        $trend = self::TREND_STABLE;

        if ($previousScore !== null) {
            $delta = round($score - $previousScore, 1);
            if ($delta >= $this->trendThreshold) {
                $trend = self::TREND_IMPROVING;
            } elseif ($delta <= -$this->trendThreshold) {
                $trend = self::TREND_DEGRADING;
            }
        }

        return [
            'score'             => $score,
            'grade'             => self::gradeForScore($score),
            'trend'             => $trend,
            'trend_delta'       => $delta,
            'total_assets'      => $totalAssets,
            'in_sync_count'     => $inSyncCount,
            'shadow_it_count'   => $shadowItCount,
            'ghost_ci_count'    => $ghostCiCount,
            'drift_count'       => $driftCount,
            'weighted_sync_pct' => $weightedSyncPct,
            'penalties'         => [
                'shadow_it'          => $shadowPenalty,
                'ghost_ci_decay'     => $ghostDecay,
                'critical_drift_age' => $criticalAgePenalty,
                'total'              => round($shadowPenalty + $ghostDecay + $criticalAgePenalty, 2),
            ],
        ];
    }
}
