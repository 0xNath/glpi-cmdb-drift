<?php

declare(strict_types=1);

namespace GlpiPlugin\Cmdbdrift;

/**
 * Computes impacted Business Services, SLA tier, criticality score, and
 * upstream/downstream paths for a GLPI Ticket or Change linked to one or more CIs.
 */
final class ImpactAnalyzer
{
    /** @var array<string, int> */
    private const SLA_TIER_RANK = [
        'tier0' => 4,
        'tier1' => 3,
        'tier2' => 2,
        'tier3' => 1,
    ];

    public function __construct(
        private readonly ImpactGraph $graph,
    ) {
    }

    /**
     * Analyze business service impact for a GLPI Ticket or Change.
     *
     * @param string                                      $recordType 'Ticket' or 'Change'
     * @param int                                         $recordId
     * @param list<array{itemtype: string, items_id: int}|string> $linkedCis  List of CMDB refs or direct node IDs
     * @param int                                         $maxDepth
     * @return array<string, mixed>
     */
    public function analyzeRecord(
        string $recordType,
        int $recordId,
        array $linkedCis,
        int $maxDepth = 10,
    ): array {
        $resolvedRoots = [];
        $missingCis = [];

        foreach ($linkedCis as $ci) {
            if (is_string($ci)) {
                if ($this->graph->hasNode($ci)) {
                    $resolvedRoots[$ci] = true;
                } else {
                    $missingCis[] = $ci;
                }
                continue;
            }

            $itemtype = (string) ($ci['itemtype'] ?? '');
            $itemsId = (int) ($ci['items_id'] ?? 0);
            $nodeId = $this->graph->findNodeByCmdb($itemtype, $itemsId);
            if ($nodeId !== null) {
                $resolvedRoots[$nodeId] = true;
            } else {
                $missingCis[] = $itemtype . ':' . $itemsId;
            }
        }

        $businessServices = [];
        $downstreamNodes = [];
        $downstreamEdges = [];
        $downstreamPaths = [];
        $upstreamPaths = [];
        $cyclesDetected = 0;

        foreach (array_keys($resolvedRoots) as $rootId) {
            $down = $this->graph->computeDownstreamBlastRadius($rootId, $maxDepth);
            $up = $this->graph->computeUpstreamDependencies($rootId, $maxDepth);

            $cyclesDetected += $down['cycles_detected'] + $up['cycles_detected'];

            foreach ($down['nodes'] as $node) {
                $downstreamNodes[$node['id']] = $node;
                $nodeType = (string) ($node['type'] ?? '');
                if (in_array($nodeType, [ImpactGraph::TYPE_BUSINESS_SERVICE, ImpactGraph::TYPE_APPLIANCE], true)) {
                    $businessServices[$node['id']] = $node;
                }
            }

            foreach ($down['edges'] as $edge) {
                $edgeKey = $edge['source'] . '->' . $edge['target'] . ':' . $edge['relation'];
                $downstreamEdges[$edgeKey] = $edge;
            }

            foreach ($down['paths'] as $path) {
                $downstreamPaths[] = $path;
            }
            foreach ($up['paths'] as $path) {
                $upstreamPaths[] = $path;
            }
        }

        $highestSlaTier = $this->resolveHighestSlaTier(array_values($businessServices));
        $criticalityScore = $this->computeCriticalityScore(
            array_values($businessServices),
            array_values($downstreamNodes),
            $highestSlaTier
        );
        $riskLevel = match (true) {
            $criticalityScore >= 80 => 'critical',
            $criticalityScore >= 55 => 'high',
            $criticalityScore >= 30 => 'medium',
            default                 => 'low',
        };

        return [
            'record_type'                => $recordType,
            'record_id'                  => $recordId,
            'resolved_roots'             => array_keys($resolvedRoots),
            'missing_cis'                => $missingCis,
            'impacted_business_services' => array_values($businessServices),
            'impacted_node_count'        => count($downstreamNodes),
            'highest_sla_tier'           => $highestSlaTier,
            'criticality_score'          => $criticalityScore,
            'risk_level'                 => $riskLevel,
            'downstream_paths'           => $downstreamPaths,
            'upstream_paths'             => $upstreamPaths,
            'cycles_detected'            => $cyclesDetected,
            'graph'                      => [
                'nodes' => array_values($downstreamNodes),
                'edges' => array_values($downstreamEdges),
            ],
            'summary'                    => $this->buildSummary(
                $recordType,
                $recordId,
                array_values($businessServices),
                $highestSlaTier,
                $criticalityScore
            ),
        ];
    }

    /**
     * @param list<array<string, mixed>> $businessServices
     */
    private function resolveHighestSlaTier(array $businessServices): string
    {
        $bestRank = 0;
        $bestTier = 'none';

        foreach ($businessServices as $svc) {
            $tier = strtolower(trim((string) ($svc['sla_tier'] ?? '')));
            $rank = self::SLA_TIER_RANK[$tier] ?? 0;
            if ($rank > $bestRank) {
                $bestRank = $rank;
                $bestTier = $tier;
            }
        }

        return $bestTier;
    }

    /**
     * @param list<array<string, mixed>> $businessServices
     * @param list<array<string, mixed>> $downstreamNodes
     */
    private function computeCriticalityScore(
        array $businessServices,
        array $downstreamNodes,
        string $highestSlaTier,
    ): int {
        if ($downstreamNodes === []) {
            return 0;
        }

        $score = match ($highestSlaTier) {
            'tier0' => 60,
            'tier1' => 45,
            'tier2' => 25,
            'tier3' => 15,
            default => 10,
        };

        // Add points for breadth of impacted business services (up to +25).
        $score += min(25, count($businessServices) * 10);

        // Add points for production environment nodes in blast radius (+10).
        foreach ($downstreamNodes as $node) {
            $env = strtolower((string) ($node['environment'] ?? ''));
            if (in_array($env, ['prod', 'production'], true)) {
                $score += 10;
                break;
            }
        }

        // Add points for large blast radius (+5).
        if (count($downstreamNodes) >= 5) {
            $score += 5;
        }

        return max(0, min(100, $score));
    }

    /**
     * @param list<array<string, mixed>> $businessServices
     */
    private function buildSummary(
        string $recordType,
        int $recordId,
        array $businessServices,
        string $highestSlaTier,
        int $criticalityScore,
    ): string {
        $count = count($businessServices);
        if ($count === 0) {
            return sprintf('%s #%d has no mapped Business Services impacted (score %d/100).', $recordType, $recordId, $criticalityScore);
        }

        $names = array_map(
            static fn (array $svc): string => (string) ($svc['label'] ?? $svc['id']),
            array_slice($businessServices, 0, 5)
        );

        return sprintf(
            '%s #%d impacts %d Business Service(s) [%s], highest SLA %s (score %d/100).',
            $recordType,
            $recordId,
            $count,
            implode(', ', $names),
            strtoupper($highestSlaTier),
            $criticalityScore
        );
    }
}
