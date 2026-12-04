<?php

declare(strict_types=1);

namespace GlpiPlugin\Cmdbdrift;

/**
 * In-memory directed dependency graph for Business Service Impact Mapping.
 *
 * Models relationships across Host -> ProcessGroup -> Service -> BusinessService / Appliance
 * with cycle-safe BFS/DFS blast-radius traversal.
 */
final class ImpactGraph
{
    public const TYPE_HOST = 'Host';
    public const TYPE_PROCESS_GROUP = 'ProcessGroup';
    public const TYPE_SERVICE = 'Service';
    public const TYPE_BUSINESS_SERVICE = 'BusinessService';
    public const TYPE_APPLIANCE = 'Appliance';

    /** @var array<string, array<string, mixed>> */
    private array $nodes = [];

    /** @var array<string, list<array{target: string, relation: string}>> */
    private array $downstream = [];

    /** @var array<string, list<array{source: string, relation: string}>> */
    private array $upstream = [];

    /**
     * Add or update a node in the impact graph.
     *
     * @param array<string, mixed> $metadata Optional keys: sla_tier, criticality, cmdb_itemtype, cmdb_id, environment
     */
    public function addNode(
        string $id,
        string $type,
        string $label,
        array $metadata = [],
    ): void {
        $this->nodes[$id] = array_merge($metadata, [
            'id'    => $id,
            'type'  => $type,
            'label' => $label,
        ]);

        if (!isset($this->downstream[$id])) {
            $this->downstream[$id] = [];
        }
        if (!isset($this->upstream[$id])) {
            $this->upstream[$id] = [];
        }
    }

    /**
     * Add a directed dependency edge: source impacts target (e.g. Host -> ProcessGroup -> Service -> BusinessService).
     */
    public function addEdge(string $sourceId, string $targetId, string $relation = 'supports'): void
    {
        if (!isset($this->nodes[$sourceId])) {
            $this->addNode($sourceId, self::TYPE_HOST, $sourceId);
        }
        if (!isset($this->nodes[$targetId])) {
            $this->addNode($targetId, self::TYPE_SERVICE, $targetId);
        }

        // Deduplicate identical edges.
        foreach ($this->downstream[$sourceId] as $existing) {
            if ($existing['target'] === $targetId && $existing['relation'] === $relation) {
                return;
            }
        }

        $this->downstream[$sourceId][] = [
            'target'   => $targetId,
            'relation' => $relation,
        ];

        $this->upstream[$targetId][] = [
            'source'   => $sourceId,
            'relation' => $relation,
        ];
    }

    public function hasNode(string $id): bool
    {
        return isset($this->nodes[$id]);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getNode(string $id): ?array
    {
        return $this->nodes[$id] ?? null;
    }

    /**
     * Find a node ID by GLPI CMDB itemtype and item ID.
     */
    public function findNodeByCmdb(string $itemtype, int $id): ?string
    {
        $needleType = strtolower(trim($itemtype));
        foreach ($this->nodes as $nodeId => $node) {
            $nodeItemtype = strtolower((string) ($node['cmdb_itemtype'] ?? ''));
            $nodeCmdbId = isset($node['cmdb_id']) ? (int) $node['cmdb_id'] : null;
            if ($nodeItemtype === $needleType && $nodeCmdbId === $id) {
                return $nodeId;
            }
        }

        $directKey = $itemtype . ':' . $id;
        return isset($this->nodes[$directKey]) ? $directKey : null;
    }

    /**
     * Cycle-safe BFS downstream blast-radius traversal from a starting node.
     *
     * @return array{
     *   root: string,
     *   nodes: list<array<string, mixed>>,
     *   edges: list<array{source: string, target: string, relation: string}>,
     *   paths: list<list<string>>,
     *   cycles_detected: int
     * }
     */
    public function computeDownstreamBlastRadius(string $startNodeId, int $maxDepth = 10): array
    {
        return $this->traverse($startNodeId, 'downstream', $maxDepth);
    }

    /**
     * Cycle-safe BFS upstream root-cause traversal from a starting node.
     *
     * @return array{
     *   root: string,
     *   nodes: list<array<string, mixed>>,
     *   edges: list<array{source: string, target: string, relation: string}>,
     *   paths: list<list<string>>,
     *   cycles_detected: int
     * }
     */
    public function computeUpstreamDependencies(string $startNodeId, int $maxDepth = 10): array
    {
        return $this->traverse($startNodeId, 'upstream', $maxDepth);
    }

    /**
     * Export the entire graph as a serializable view model for the read-only SVG/DOM renderer.
     *
     * @return array{nodes: list<array<string, mixed>>, edges: list<array{source: string, target: string, relation: string}>}
     */
    public function toViewModel(): array
    {
        $edges = [];
        foreach ($this->downstream as $sourceId => $targets) {
            foreach ($targets as $edge) {
                $edges[] = [
                    'source'   => $sourceId,
                    'target'   => $edge['target'],
                    'relation' => $edge['relation'],
                ];
            }
        }

        return [
            'nodes' => array_values($this->nodes),
            'edges' => $edges,
        ];
    }

    /**
     * @return array{
     *   root: string,
     *   nodes: list<array<string, mixed>>,
     *   edges: list<array{source: string, target: string, relation: string}>,
     *   paths: list<list<string>>,
     *   cycles_detected: int
     * }
     */
    private function traverse(string $startNodeId, string $direction, int $maxDepth): array
    {
        if (!isset($this->nodes[$startNodeId])) {
            return [
                'root'            => $startNodeId,
                'nodes'           => [],
                'edges'           => [],
                'paths'           => [],
                'cycles_detected' => 0,
            ];
        }

        $visited = [$startNodeId => true];
        $resultNodes = [$this->nodes[$startNodeId]];
        $resultEdges = [];
        $edgeSeen = [];
        $paths = [];
        $cyclesDetected = 0;

        /** @var list<array{node: string, depth: int, path: list<string>}> $queue */
        $queue = [
            ['node' => $startNodeId, 'depth' => 0, 'path' => [$startNodeId]],
        ];

        while ($queue !== []) {
            $current = array_shift($queue);
            $nodeId = $current['node'];
            $depth = $current['depth'];
            $path = $current['path'];

            if ($depth >= $maxDepth) {
                if (count($path) > 1) {
                    $paths[] = $path;
                }
                continue;
            }

            $neighbors = $direction === 'downstream'
                ? ($this->downstream[$nodeId] ?? [])
                : ($this->upstream[$nodeId] ?? []);

            $expanded = false;
            foreach ($neighbors as $edge) {
                $nextId = $direction === 'downstream' ? $edge['target'] : $edge['source'];
                $edgeSource = $direction === 'downstream' ? $nodeId : $nextId;
                $edgeTarget = $direction === 'downstream' ? $nextId : $nodeId;
                $edgeKey = $edgeSource . '->' . $edgeTarget . ':' . $edge['relation'];

                if (!isset($edgeSeen[$edgeKey])) {
                    $edgeSeen[$edgeKey] = true;
                    $resultEdges[] = [
                        'source'   => $edgeSource,
                        'target'   => $edgeTarget,
                        'relation' => $edge['relation'],
                    ];
                }

                // Cycle check on current path.
                if (in_array($nextId, $path, true)) {
                    $cyclesDetected++;
                    continue;
                }

                if (!isset($visited[$nextId])) {
                    $visited[$nextId] = true;
                    if (isset($this->nodes[$nextId])) {
                        $resultNodes[] = $this->nodes[$nextId];
                    }
                    $queue[] = [
                        'node'  => $nextId,
                        'depth' => $depth + 1,
                        'path'  => array_merge($path, [$nextId]),
                    ];
                    $expanded = true;
                }
            }

            if (!$expanded && count($path) > 1) {
                $paths[] = $path;
            }
        }

        return [
            'root'            => $startNodeId,
            'nodes'           => $resultNodes,
            'edges'           => $resultEdges,
            'paths'           => $paths,
            'cycles_detected' => $cyclesDetected,
        ];
    }
}
