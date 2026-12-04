<?php

declare(strict_types=1);

namespace GlpiPlugin\Cmdbdrift;

/**
 * Read-only Dynatrace Entities API v2 adapter (HOST, SERVICE, PROCESS_GROUP, APPLICATION).
 *
 * Security controls:
 * - Strict HTTPS-only SSRF validation (rejects private/loopback/link-local/reserved IPs & credentials).
 * - Hard pagination cap to prevent runaway memory/API usage.
 * - Redirects disabled on live HTTP calls.
 */
final class DynatraceAdapter implements SourceAdapter
{
    public const HARD_MAX_PAGES = 20;

    /** @var list<string> */
    public const SUPPORTED_ENTITY_TYPES = [
        'HOST',
        'SERVICE',
        'PROCESS_GROUP',
        'APPLICATION',
    ];

    private readonly string $baseUrl;
    private readonly int $maxPages;

    /** @var callable|null */
    private $httpTransport;

    /** @var callable|null */
    private $dnsResolver;

    /** @var list<array{source: string, target: string, relation: string, source_type: string, target_type: string}> */
    private array $lastEdges = [];

    /**
     * @param callable|null $httpTransport Signature: fn(string $url, array<string, string> $headers): array{status: int, body: string}
     * @param callable|null $dnsResolver   Signature: fn(string $host): list<string> (returns IPv4/IPv6 addresses)
     */
    public function __construct(
        string $baseUrl,
        private readonly string $apiToken,
        int $maxPages = 10,
        ?callable $httpTransport = null,
        ?callable $dnsResolver = null,
    ) {
        $this->dnsResolver = $dnsResolver;
        $this->baseUrl = self::validateBaseUrl($baseUrl, $this->dnsResolver);
        $this->maxPages = max(1, min(self::HARD_MAX_PAGES, $maxPages));
        $this->httpTransport = $httpTransport;
    }

    public function getSourceName(): string
    {
        return NormalizedAsset::SOURCE_DYNATRACE;
    }

    /**
     * Validate Dynatrace base URL with strict SSRF protections.
     *
     * @throws \InvalidArgumentException
     */
    public static function validateBaseUrl(string $url, ?callable $dnsResolver = null): string
    {
        $trimmed = rtrim(trim($url), '/');
        if ($trimmed === '') {
            throw new \InvalidArgumentException('Dynatrace base URL must not be empty.');
        }

        $parts = parse_url($trimmed);
        if (!is_array($parts)) {
            throw new \InvalidArgumentException('Dynatrace base URL is malformed.');
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if ($scheme !== 'https') {
            throw new \InvalidArgumentException('Dynatrace base URL must use https:// scheme.');
        }

        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new \InvalidArgumentException('Dynatrace base URL must not contain embedded credentials.');
        }

        $host = strtolower(trim((string) ($parts['host'] ?? ''), '[]'));
        if ($host === '' || $host === 'localhost' || str_ends_with($host, '.localhost') || str_ends_with($host, '.local') || str_ends_with($host, '.internal')) {
            throw new \InvalidArgumentException('Dynatrace host is not allowed (local/internal hostname rejected).');
        }

        if (isset($parts['port']) && !in_array((int) $parts['port'], [443, 8443], true)) {
            throw new \InvalidArgumentException('Dynatrace base URL port must be 443 or 8443.');
        }

        // If host is an IP literal, reject private/reserved ranges immediately.
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            if (!self::isPublicIp($host)) {
                throw new \InvalidArgumentException('Dynatrace base URL must not target a private, loopback, or reserved IP.');
            }
        } else {
            // Resolve DNS and ensure every resolved IP is public (prevents DNS rebinding/internal hostnames).
            $ips = self::resolveHostIps($host, $dnsResolver);
            foreach ($ips as $ip) {
                if (!self::isPublicIp($ip)) {
                    throw new \InvalidArgumentException('Dynatrace host resolved to a private, loopback, or reserved IP.');
                }
            }
        }

        return $trimmed;
    }

    /**
     * Check whether an IPv4 or IPv6 address is strictly globally routable.
     */
    public static function isPublicIp(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        return filter_var(
            $ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        ) !== false;
    }

    /**
     * Fetch and normalize Dynatrace entities across supported types with pagination cap.
     *
     * @param array<string, mixed> $options Optional keys: 'entity_types' => list<string>, 'from' => string
     * @return list<NormalizedAsset>
     */
    public function fetchAssets(array $options = []): array
    {
        $requestedTypes = $options['entity_types'] ?? self::SUPPORTED_ENTITY_TYPES;
        $types = [];
        foreach ((array) $requestedTypes as $type) {
            $upper = strtoupper(trim((string) $type));
            if (in_array($upper, self::SUPPORTED_ENTITY_TYPES, true)) {
                $types[] = $upper;
            }
        }
        if ($types === []) {
            $types = self::SUPPORTED_ENTITY_TYPES;
        }

        $from = isset($options['from']) ? (string) $options['from'] : 'now-24h';
        $assets = [];
        $this->lastEdges = [];

        foreach ($types as $entityType) {
            $pageCount = 0;
            $nextPageKey = null;

            do {
                if ($pageCount >= $this->maxPages) {
                    break;
                }

                if ($nextPageKey !== null) {
                    $url = $this->baseUrl . '/api/v2/entities?nextPageKey=' . rawurlencode($nextPageKey);
                } else {
                    $query = http_build_query([
                        'entitySelector' => sprintf('type("%s")', $entityType),
                        'from'           => $from,
                        'fields'         => '+properties,+tags,+fromRelationships,+toRelationships,+lastSeenTms',
                    ]);
                    $url = $this->baseUrl . '/api/v2/entities?' . $query;
                }

                $response = $this->request($url);
                $pageCount++;

                if ($response['status'] < 200 || $response['status'] >= 300) {
                    throw new \RuntimeException(sprintf(
                        'Dynatrace API returned HTTP %d for entity type %s.',
                        $response['status'],
                        $entityType
                    ));
                }

                /** @var mixed $decoded */
                $decoded = json_decode($response['body'], true);
                if (!is_array($decoded)) {
                    throw new \RuntimeException('Dynatrace API returned invalid JSON.');
                }

                $entities = is_array($decoded['entities'] ?? null) ? $decoded['entities'] : [];
                foreach ($entities as $entity) {
                    if (!is_array($entity)) {
                        continue;
                    }
                    $assets[] = $this->normalizeEntity($entity, $entityType);
                    $this->extractRelationships($entity, $entityType);
                }

                $rawNext = $decoded['nextPageKey'] ?? null;
                $nextPageKey = (is_string($rawNext) && $rawNext !== '') ? $rawNext : null;
            } while ($nextPageKey !== null);
        }

        return $assets;
    }

    /**
     * Return dependency edges extracted during the last fetchAssets() call (or fetch on demand).
     *
     * @param array<string, mixed> $options
     * @return list<array{source: string, target: string, relation: string, source_type: string, target_type: string}>
     */
    public function fetchDependencies(array $options = []): array
    {
        if ($this->lastEdges === [] && ($options['auto_fetch'] ?? false) === true) {
            $this->fetchAssets($options);
        }

        return $this->lastEdges;
    }

    /**
     * Normalize a single Dynatrace entity JSON object into a NormalizedAsset.
     *
     * @param array<string, mixed> $entity
     */
    public function normalizeEntity(array $entity, string $defaultType = 'HOST'): NormalizedAsset
    {
        $entityId = (string) ($entity['entityId'] ?? '');
        $entityType = strtoupper((string) ($entity['type'] ?? $defaultType));
        $displayName = trim((string) ($entity['displayName'] ?? $entityId));
        $props = is_array($entity['properties'] ?? null) ? $entity['properties'] : [];

        $hostname = trim((string) ($props['detectedName'] ?? $props['hostName'] ?? $displayName));
        $fqdn = isset($props['dnsNames']) && is_array($props['dnsNames']) && isset($props['dnsNames'][0])
            ? (string) $props['dnsNames'][0]
            : (isset($props['fqdn']) ? (string) $props['fqdn'] : null);

        $ips = [];
        if (isset($props['ipAddress']) && is_array($props['ipAddress'])) {
            foreach ($props['ipAddress'] as $ip) {
                $ips[] = (string) $ip;
            }
        }

        $tags = [];
        $environment = null;
        $criticality = null;
        if (isset($entity['tags']) && is_array($entity['tags'])) {
            foreach ($entity['tags'] as $tagObj) {
                if (is_string($tagObj)) {
                    $tags[] = $tagObj;
                    continue;
                }
                if (!is_array($tagObj)) {
                    continue;
                }
                $key = trim((string) ($tagObj['key'] ?? ''));
                $val = trim((string) ($tagObj['value'] ?? ''));
                if ($key === '') {
                    continue;
                }
                $tags[] = $val !== '' ? ($key . ':' . $val) : $key;
                $lowerKey = strtolower($key);
                if (in_array($lowerKey, ['env', 'environment', 'stage'], true) && $val !== '') {
                    $environment = $val;
                }
                if (in_array($lowerKey, ['criticality', 'tier', 'sla'], true) && $val !== '') {
                    $criticality = strtolower($val);
                }
            }
        }

        $tags[] = 'dt_type:' . strtolower($entityType);

        $osName = isset($props['osType']) ? (string) $props['osType'] : null;
        $osVersion = isset($props['osVersion']) ? (string) $props['osVersion'] : null;
        $cpuCores = isset($props['cpuCores']) ? (int) $props['cpuCores'] : null;

        $ramMb = null;
        if (isset($props['memoryTotal'])) {
            // Dynatrace memoryTotal is in bytes.
            $bytes = (float) $props['memoryTotal'];
            $ramMb = $bytes > 1048576 ? (int) round($bytes / 1048576) : (int) round($bytes);
        }

        $lastSeenAt = null;
        if (isset($entity['lastSeenTms'])) {
            $tms = (int) $entity['lastSeenTms'];
            $lastSeenAt = $tms > 9999999999 ? (int) floor($tms / 1000) : $tms;
        }

        $software = [];
        if (isset($props['softwareTechnologies']) && is_array($props['softwareTechnologies'])) {
            foreach ($props['softwareTechnologies'] as $tech) {
                if (is_array($tech) && !empty($tech['type'])) {
                    $software[(string) $tech['type']] = (string) ($tech['version'] ?? 'unknown');
                }
            }
        }

        return new NormalizedAsset(
            source: NormalizedAsset::SOURCE_DYNATRACE,
            externalId: $entityId,
            hostname: $hostname !== '' ? $hostname : $entityId,
            fqdn: $fqdn,
            serial: isset($props['serialNumber']) ? (string) $props['serialNumber'] : null,
            uuid: isset($props['biosUuid']) ? (string) $props['biosUuid'] : (isset($props['uuid']) ? (string) $props['uuid'] : null),
            osName: $osName,
            osVersion: $osVersion,
            cpuCores: $cpuCores,
            ramMb: $ramMb,
            ipAddresses: $ips,
            runningServices: $entityType === 'SERVICE' ? [$displayName] : [],
            openPorts: [],
            tags: $tags,
            environment: $environment,
            criticality: $criticality,
            status: 'active',
            lastSeenAt: $lastSeenAt,
            softwareVersions: $software,
        );
    }

    /**
     * Extract directed dependency edges from Dynatrace entity relationships.
     *
     * @param array<string, mixed> $entity
     */
    private function extractRelationships(array $entity, string $sourceType): void
    {
        $sourceId = (string) ($entity['entityId'] ?? '');
        if ($sourceId === '') {
            return;
        }

        $fromRels = is_array($entity['fromRelationships'] ?? null) ? $entity['fromRelationships'] : [];
        foreach ($fromRels as $relName => $targets) {
            if (!is_array($targets)) {
                continue;
            }
            foreach ($targets as $target) {
                if (!is_array($target) || empty($target['id'])) {
                    continue;
                }
                $this->lastEdges[] = [
                    'source'      => $sourceId,
                    'target'      => (string) $target['id'],
                    'relation'    => (string) $relName,
                    'source_type' => $sourceType,
                    'target_type' => strtoupper((string) ($target['type'] ?? 'UNKNOWN')),
                ];
            }
        }
    }

    /**
     * @return array{status: int, body: string}
     */
    private function request(string $url): array
    {
        $headers = [
            'Authorization' => 'Api-Token ' . $this->apiToken,
            'Accept'        => 'application/json',
        ];

        if ($this->httpTransport !== null) {
            /** @var array{status: int, body: string} $result */
            $result = ($this->httpTransport)($url, $headers);
            return $result;
        }

        if (!function_exists('curl_init')) {
            throw new \RuntimeException('PHP cURL extension is required for live Dynatrace requests.');
        }

        $ch = curl_init($url);
        if ($ch === false) {
            throw new \RuntimeException('Failed to initialize cURL session.');
        }

        $headerLines = [];
        foreach ($headers as $k => $v) {
            $headerLines[] = $k . ': ' . $v;
        }

        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT        => 15,
            CURLOPT_HTTPHEADER     => $headerLines,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_PROTOCOLS      => CURLPROTO_HTTPS,
        ]);

        $body = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $error = curl_error($ch);
        curl_close($ch);

        if ($body === false) {
            throw new \RuntimeException('Dynatrace HTTP request failed: ' . $error);
        }

        return [
            'status' => $status,
            'body'   => (string) $body,
        ];
    }

    /**
     * @return list<string>
     */
    private static function resolveHostIps(string $host, ?callable $dnsResolver): array
    {
        if ($dnsResolver !== null) {
            /** @var list<string> $resolved */
            $resolved = $dnsResolver($host);
            return $resolved;
        }

        $ips = [];
        $records = @dns_get_record($host, DNS_A | DNS_AAAA);
        if (is_array($records)) {
            foreach ($records as $record) {
                if (isset($record['ip'])) {
                    $ips[] = (string) $record['ip'];
                }
                if (isset($record['ipv6'])) {
                    $ips[] = (string) $record['ipv6'];
                }
            }
        }

        return $ips;
    }
}
