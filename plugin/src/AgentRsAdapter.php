<?php

declare(strict_types=1);

namespace GlpiPlugin\Cmdbdrift;

/**
 * Telemetry snapshot adapter for glpi-agent-rs (normalized JSON inventory / WS state payloads).
 *
 * Security controls:
 * - Mandatory HMAC-SHA256 signature verification using constant-time hash_equals().
 * - Optional timestamp replay-window check (default ±300s).
 */
final class AgentRsAdapter implements SourceAdapter
{
    public const DEFAULT_MAX_SKEW_SECONDS = 300;

    /** @var list<NormalizedAsset> */
    private array $assets = [];

    /** @var list<array{source: string, target: string, relation: string, source_type: string, target_type: string}> */
    private array $edges = [];

    public function __construct(
        private readonly string $hmacSecret,
        private readonly int $maxSkewSeconds = self::DEFAULT_MAX_SKEW_SECONDS,
    ) {
    }

    public function getSourceName(): string
    {
        return NormalizedAsset::SOURCE_AGENT_RS;
    }

    /**
     * Verify HMAC-SHA256 signature for an incoming glpi-agent-rs telemetry payload.
     */
    public static function verifySignature(
        string $rawPayload,
        string $signatureHeader,
        string $secret,
        ?int $timestamp = null,
        int $maxSkewSeconds = self::DEFAULT_MAX_SKEW_SECONDS,
        ?int $now = null,
    ): bool {
        if ($secret === '' || trim($signatureHeader) === '') {
            return false;
        }

        if ($timestamp !== null) {
            $referenceNow = $now ?? time();
            if (abs($referenceNow - $timestamp) > $maxSkewSeconds) {
                return false;
            }
        }

        $provided = trim($signatureHeader);
        if (str_starts_with(strtolower($provided), 'sha256=')) {
            $provided = substr($provided, 7);
        }

        if (!preg_match('/^[a-f0-9]{64}$/i', $provided)) {
            return false;
        }

        $signingInput = $timestamp !== null
            ? ($timestamp . '.' . $rawPayload)
            : $rawPayload;

        $expected = hash_hmac('sha256', $signingInput, $secret);

        return hash_equals(strtolower($expected), strtolower($provided));
    }

    /**
     * Ingest and verify a signed JSON snapshot from glpi-agent-rs.
     *
     * @throws \RuntimeException on invalid signature or malformed JSON
     * @return list<NormalizedAsset>
     */
    public function ingestSignedPayload(
        string $rawPayload,
        string $signatureHeader,
        ?int $timestamp = null,
        ?int $now = null,
    ): array {
        if (!self::verifySignature($rawPayload, $signatureHeader, $this->hmacSecret, $timestamp, $this->maxSkewSeconds, $now)) {
            throw new \RuntimeException('Invalid or expired glpi-agent-rs HMAC-SHA256 signature.');
        }

        /** @var mixed $decoded */
        $decoded = json_decode($rawPayload, true);
        if (!is_array($decoded)) {
            throw new \RuntimeException('glpi-agent-rs payload is not valid JSON.');
        }

        // Accept glpi-agent-rs v0.2.0 envelopes (inventory.delta / cmdb_snapshot),
        // { "agents": [...] } / { "snapshots": [...] } batches, or a single agent snapshot object.
        $items = $this->extractSnapshotItems($decoded);

        $ingested = [];
        foreach ($items as $item) {
            if (!is_array($item)) {
                continue;
            }
            $asset = $this->normalizeSnapshot($item);
            $ingested[] = $asset;
            $this->assets[] = $asset;
            $this->extractHostServiceEdges($asset);
        }

        return $ingested;
    }

    /**
     * Normalize a single glpi-agent-rs JSON snapshot into a NormalizedAsset.
     *
     * @param array<string, mixed> $snapshot
     */
    public function normalizeSnapshot(array $snapshot): NormalizedAsset
    {
        $hostname = trim((string) ($snapshot['hostname'] ?? ''));
        $agentId = trim((string) ($snapshot['agent_id'] ?? $snapshot['uuid'] ?? $hostname));
        if ($hostname === '' && $agentId === '') {
            throw new \InvalidArgumentException('glpi-agent-rs snapshot requires hostname or agent_id.');
        }

        $os = is_array($snapshot['os'] ?? null) ? $snapshot['os'] : [];
        $osName = isset($os['name']) ? (string) $os['name'] : (isset($snapshot['os_name']) ? (string) $snapshot['os_name'] : null);
        $osVersion = isset($os['version']) ? (string) $os['version'] : (isset($snapshot['os_version']) ? (string) $snapshot['os_version'] : null);

        $hardware = is_array($snapshot['hardware'] ?? null) ? $snapshot['hardware'] : [];
        $cpuCores = isset($hardware['cpu_cores'])
            ? (int) $hardware['cpu_cores']
            : (isset($snapshot['cpu_cores']) ? (int) $snapshot['cpu_cores'] : null);
        $ramMb = isset($hardware['ram_mb'])
            ? (int) $hardware['ram_mb']
            : (isset($snapshot['ram_mb']) ? (int) $snapshot['ram_mb'] : null);

        $ips = is_array($snapshot['ips'] ?? null)
            ? array_map(static fn ($ip): string => (string) $ip, $snapshot['ips'])
            : (is_array($snapshot['ip_addresses'] ?? null)
                ? array_map(static fn ($ip): string => (string) $ip, $snapshot['ip_addresses'])
                : []);

        $services = is_array($snapshot['running_services'] ?? null)
            ? array_map(static fn ($s): string => (string) $s, $snapshot['running_services'])
            : [];

        $ports = is_array($snapshot['open_ports'] ?? null)
            ? array_map(static fn ($p): int => (int) $p, $snapshot['open_ports'])
            : [];

        $tags = is_array($snapshot['tags'] ?? null)
            ? array_map(static fn ($t): string => (string) $t, $snapshot['tags'])
            : [];

        $software = [];
        if (isset($snapshot['software']) && is_array($snapshot['software'])) {
            foreach ($snapshot['software'] as $k => $v) {
                if (is_array($v) && isset($v['name'], $v['version'])) {
                    $software[(string) $v['name']] = (string) $v['version'];
                } elseif (is_string($k)) {
                    $software[$k] = (string) $v;
                }
            }
        }

        $lastSeen = isset($snapshot['timestamp']) ? (int) $snapshot['timestamp'] : time();

        return new NormalizedAsset(
            source: NormalizedAsset::SOURCE_AGENT_RS,
            externalId: $agentId !== '' ? $agentId : $hostname,
            hostname: $hostname !== '' ? $hostname : $agentId,
            fqdn: isset($snapshot['fqdn']) ? (string) $snapshot['fqdn'] : null,
            serial: isset($snapshot['serial']) ? (string) $snapshot['serial'] : null,
            uuid: isset($snapshot['uuid']) ? (string) $snapshot['uuid'] : null,
            osName: $osName,
            osVersion: $osVersion,
            cpuCores: $cpuCores,
            ramMb: $ramMb,
            ipAddresses: $ips,
            runningServices: $services,
            openPorts: $ports,
            tags: $tags,
            environment: isset($snapshot['environment']) ? (string) $snapshot['environment'] : null,
            criticality: isset($snapshot['criticality']) ? (string) $snapshot['criticality'] : null,
            status: 'active',
            lastSeenAt: $lastSeen,
            softwareVersions: $software,
        );
    }

    /**
     * @param array<string, mixed> $options
     * @return list<NormalizedAsset>
     */
    public function fetchAssets(array $options = []): array
    {
        return $this->assets;
    }

    /**
     * @param array<string, mixed> $options
     * @return list<array{source: string, target: string, relation: string, source_type: string, target_type: string}>
     */
    public function fetchDependencies(array $options = []): array
    {
        return $this->edges;
    }

    private function extractHostServiceEdges(NormalizedAsset $asset): void
    {
        $hostNode = 'host:' . $asset->canonicalHostname();
        foreach ($asset->runningServices as $service) {
            $this->edges[] = [
                'source'      => $hostNode,
                'target'      => 'service:' . strtolower($service),
                'relation'    => 'hosts',
                'source_type' => 'Host',
                'target_type' => 'Service',
            ];
        }
    }

    /**
     * Extract individual agent snapshot payloads from v0.1/v0.2 glpi-agent-rs envelopes.
     *
     * @param array<string, mixed> $decoded
     * @return list<array<string, mixed>>
     */
    private function extractSnapshotItems(array $decoded): array
    {
        if (isset($decoded['agents']) && is_array($decoded['agents'])) {
            return array_values(array_filter($decoded['agents'], 'is_array'));
        }

        if (isset($decoded['snapshots']) && is_array($decoded['snapshots'])) {
            return array_values(array_filter($decoded['snapshots'], 'is_array'));
        }

        if (isset($decoded['agent']) && is_array($decoded['agent'])) {
            $agent = $decoded['agent'];
            if (isset($decoded['changes']) && is_array($decoded['changes'])) {
                foreach ($decoded['changes'] as $field => $value) {
                    if (!array_key_exists($field, $agent)) {
                        $agent[$field] = $value;
                    }
                }
            }
            if (!isset($agent['timestamp']) && isset($decoded['timestamp'])) {
                $agent['timestamp'] = $decoded['timestamp'];
            }
            return [$agent];
        }

        return [$decoded];
    }
}
