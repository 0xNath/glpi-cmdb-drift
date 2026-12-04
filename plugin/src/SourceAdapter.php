<?php

declare(strict_types=1);

namespace GlpiPlugin\Cmdbdrift;

/**
 * Contract for read-only asset & topology discovery adapters.
 */
interface SourceAdapter
{
    /**
     * Canonical identifier for this source (e.g. 'dynatrace', 'glpi-agent-rs').
     */
    public function getSourceName(): string;

    /**
     * Fetch normalized assets from the upstream source.
     *
     * @param array<string, mixed> $options
     * @return list<NormalizedAsset>
     */
    public function fetchAssets(array $options = []): array;

    /**
     * Fetch directed dependency edges (source, target, relation) discovered by this source.
     *
     * @param array<string, mixed> $options
     * @return list<array{source: string, target: string, relation: string, source_type?: string, target_type?: string}>
     */
    public function fetchDependencies(array $options = []): array;
}
