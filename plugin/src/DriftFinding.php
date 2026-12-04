<?php

declare(strict_types=1);

namespace GlpiPlugin\Cmdbdrift;

/**
 * Immutable drift or Shadow IT finding produced by DriftEngine.
 */
final class DriftFinding
{
    public const TYPE_SHADOW_IT = 'shadow_it';
    public const TYPE_GHOST_CI = 'ghost_ci';
    public const TYPE_ATTRIBUTE_DRIFT = 'attribute_drift';
    public const TYPE_IN_SYNC = 'in_sync';

    public const SEVERITY_LOW = 'low';
    public const SEVERITY_MEDIUM = 'medium';
    public const SEVERITY_HIGH = 'high';
    public const SEVERITY_CRITICAL = 'critical';

    public const STATUS_OPEN = 'open';
    public const STATUS_APPROVED = 'approved';
    public const STATUS_APPLIED = 'applied';
    public const STATUS_IGNORED = 'ignored';

    public const PROPOSAL_CREATE_CI = 'create_ci';
    public const PROPOSAL_UPDATE_ATTRIBUTES = 'update_attributes';
    public const PROPOSAL_RETIRE_CI = 'retire_ci';
    public const PROPOSAL_IGNORE_WITH_REASON = 'ignore_with_reason';

    /**
     * @param array<string, array{cmdb: mixed, live: mixed}> $diffs
     * @param list<string>                                   $proposals
     * @param array<string, mixed>                           $metadata
     */
    public function __construct(
        public readonly string $type,
        public readonly string $severity,
        public readonly string $fingerprint,
        public readonly string $source,
        public readonly string $assetKey,
        public readonly string $hostname,
        public readonly ?string $cmdbItemtype = null,
        public readonly ?int $cmdbId = null,
        public readonly array $diffs = [],
        public readonly array $proposals = [],
        public readonly string $status = self::STATUS_OPEN,
        public readonly int $detectedAt = 0,
        public readonly array $metadata = [],
    ) {
    }

    /**
     * Compute a deterministic SHA-256 deduplication fingerprint.
     *
     * @param list<string> $driftedFields
     */
    public static function computeFingerprint(
        string $assetKey,
        string $type,
        array $driftedFields = [],
    ): string {
        $fields = array_values(array_unique(array_map('strtolower', $driftedFields)));
        sort($fields);

        $canonical = implode('|', [
            strtolower(trim($assetKey)),
            strtolower(trim($type)),
            implode(',', $fields),
        ]);

        return hash('sha256', $canonical);
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'type'          => $this->type,
            'severity'      => $this->severity,
            'fingerprint'   => $this->fingerprint,
            'source'        => $this->source,
            'asset_key'     => $this->assetKey,
            'hostname'      => $this->hostname,
            'cmdb_itemtype' => $this->cmdbItemtype,
            'cmdb_id'       => $this->cmdbId,
            'diffs'         => $this->diffs,
            'proposals'     => $this->proposals,
            'status'        => $this->status,
            'detected_at'   => $this->detectedAt,
            'metadata'      => $this->metadata,
        ];
    }
}
