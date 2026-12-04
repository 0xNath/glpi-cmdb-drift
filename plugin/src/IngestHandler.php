<?php

declare(strict_types=1);

namespace GlpiPlugin\Cmdbdrift;

/**
 * Request handler for the live glpi-agent-rs v0.2.0 HMAC-SHA256 webhook endpoint
 * (`front/ingest.php`), supporting `inventory.delta` and `cmdb_snapshot` payloads.
 */
final class IngestHandler
{
    public const MAX_PAYLOAD_BYTES = 2_097_152; // 2 MiB

    /** @var list<string> */
    public const ALLOWED_EVENTS = [
        'inventory.delta',
        'cmdb_snapshot',
    ];

    public function __construct(
        private readonly int $maxSkewSeconds = AgentRsAdapter::DEFAULT_MAX_SKEW_SECONDS,
        private readonly ?EcosystemBridge $bridge = null,
    ) {
    }

    /**
     * Process an incoming webhook request and return an HTTP status code and JSON body.
     *
     * @param array<string, mixed>  $headers    HTTP headers (e.g. $_SERVER or normalized header map)
     * @param list<NormalizedAsset> $cmdbAssets Optional CMDB baseline for immediate drift evaluation
     * @return array{status: int, body: array<string, mixed>}
     */
    public function handle(
        string $method,
        string $rawBody,
        array $headers,
        string $hmacSecret,
        array $cmdbAssets = [],
        ?int $now = null,
    ): array {
        $referenceNow = $now ?? time();

        if (strtoupper(trim($method)) !== 'POST') {
            return [
                'status' => 405,
                'body'   => ['error' => 'Method Not Allowed. Use POST.'],
            ];
        }

        if (strlen($rawBody) === 0) {
            return [
                'status' => 400,
                'body'   => ['error' => 'Empty request body.'],
            ];
        }

        if (strlen($rawBody) > self::MAX_PAYLOAD_BYTES) {
            return [
                'status' => 413,
                'body'   => ['error' => 'Payload exceeds maximum allowed size (2 MiB).'],
            ];
        }

        if (trim($hmacSecret) === '') {
            return [
                'status' => 503,
                'body'   => ['error' => 'glpi-agent-rs HMAC secret is not configured.'],
            ];
        }

        $signature = self::extractHeader($headers, 'X-Agent-Signature');
        $timestampRaw = self::extractHeader($headers, 'X-Agent-Timestamp');

        if ($signature === '' || $timestampRaw === '' || !preg_match('/^\d{1,12}$/', $timestampRaw)) {
            return [
                'status' => 401,
                'body'   => ['error' => 'Missing or malformed X-Agent-Signature / X-Agent-Timestamp headers.'],
            ];
        }

        $timestamp = (int) $timestampRaw;
        if (!AgentRsAdapter::verifySignature($rawBody, $signature, $hmacSecret, $timestamp, $this->maxSkewSeconds, $referenceNow)) {
            return [
                'status' => 401,
                'body'   => ['error' => 'Invalid or expired HMAC-SHA256 signature.'],
            ];
        }

        /** @var mixed $decoded */
        $decoded = json_decode($rawBody, true);
        if (!is_array($decoded)) {
            return [
                'status' => 400,
                'body'   => ['error' => 'Malformed JSON payload.'],
            ];
        }

        $eventType = strtolower(trim((string) ($decoded['event'] ?? 'cmdb_snapshot')));
        if (!in_array($eventType, self::ALLOWED_EVENTS, true)) {
            return [
                'status' => 400,
                'body'   => [
                    'error'          => sprintf('Unsupported event type "%s".', $eventType),
                    'allowed_events' => self::ALLOWED_EVENTS,
                ],
            ];
        }

        try {
            $adapter = new AgentRsAdapter($hmacSecret, $this->maxSkewSeconds);
            $ingested = $adapter->ingestSignedPayload($rawBody, $signature, $timestamp, $referenceNow);
        } catch (\Throwable $e) {
            return [
                'status' => 400,
                'body'   => ['error' => $e->getMessage()],
            ];
        }

        $engine = new DriftEngine();
        $findings = $engine->analyze($cmdbAssets, $ingested, $referenceNow);
        $scorer = new HealthScorer();
        $health = $scorer->score($findings, null, $referenceNow);

        $counts = [
            DriftFinding::TYPE_SHADOW_IT       => 0,
            DriftFinding::TYPE_GHOST_CI        => 0,
            DriftFinding::TYPE_ATTRIBUTE_DRIFT => 0,
            DriftFinding::TYPE_IN_SYNC         => 0,
        ];
        foreach ($findings as $finding) {
            if (isset($counts[$finding->type])) {
                $counts[$finding->type]++;
            }
        }

        $summary = [
            'status'          => 'accepted',
            'event'           => $eventType,
            'ingested_count'  => count($ingested),
            'edges_extracted' => count($adapter->fetchDependencies()),
            'findings_count'  => count($findings),
            'findings_by_type'=> $counts,
            'health_score'    => $health['score'],
            'health_grade'    => $health['grade'],
            'received_at'     => $referenceNow,
        ];

        $bridge = $this->bridge ?? new EcosystemBridge();
        $bridge->publishRealtimeEvent('drift.ingested', $summary);
        $bridge->emitSiemAuditEvent('agent_rs_ingest', [
            'event'          => $eventType,
            'ingested_count' => count($ingested),
            'health_score'   => $health['score'],
        ]);

        return [
            'status' => 200,
            'body'   => $summary,
        ];
    }

    /**
     * Case-insensitive header extraction supporting both raw header names and PHP $_SERVER HTTP_* keys.
     *
     * @param array<string, mixed> $headers
     */
    private static function extractHeader(array $headers, string $name): string
    {
        $lowerTarget = strtolower($name);
        $serverKey = 'http_' . str_replace('-', '_', $lowerTarget);

        foreach ($headers as $key => $value) {
            $normalizedKey = strtolower((string) $key);
            if ($normalizedKey === $lowerTarget || $normalizedKey === $serverKey) {
                return trim((string) $value);
            }
        }

        return '';
    }
}
