<?php

declare(strict_types=1);

namespace GlpiPlugin\Cmdbdrift;

/**
 * Deterministic Shadow IT Owner Attribution Heuristics.
 *
 * Suggests the most likely owning GLPI Group and Technical Lead for discovered
 * Shadow IT assets using configurable deterministic rules:
 * 1. Subnet / VLAN IPv4 CIDR mapping
 * 2. Hostname prefix / regex pattern
 * 3. Dynatrace management zone / host tags
 * 4. Listening service / open port signature
 */
final class OwnerAttributor
{
    public const CONFIDENCE_HIGH = 'high';
    public const CONFIDENCE_MEDIUM = 'medium';
    public const CONFIDENCE_LOW = 'low';

    public const FALLBACK_GROUP = 'Infrastructure Triage';

    /**
     * @var array{
     *     cidrs: list<array{cidr: string, group: string, lead?: string, weight?: int}>,
     *     hostnames: list<array{pattern: string, group: string, lead?: string, weight?: int}>,
     *     tags: list<array{tag: string, group: string, lead?: string, weight?: int}>,
     *     services: list<array{service?: string, port?: int, group: string, lead?: string, weight?: int}>
     * }
     */
    private readonly array $rules;

    /**
     * @param array<string, mixed>|null $rules Optional custom ruleset; null uses built-in defaults.
     */
    public function __construct(?array $rules = null)
    {
        $defaults = self::defaultRules();
        if ($rules === null) {
            $this->rules = $defaults;
            return;
        }

        $this->rules = [
            'cidrs'     => isset($rules['cidrs']) && is_array($rules['cidrs']) ? array_values($rules['cidrs']) : $defaults['cidrs'],
            'hostnames' => isset($rules['hostnames']) && is_array($rules['hostnames']) ? array_values($rules['hostnames']) : $defaults['hostnames'],
            'tags'      => isset($rules['tags']) && is_array($rules['tags']) ? array_values($rules['tags']) : $defaults['tags'],
            'services'  => isset($rules['services']) && is_array($rules['services']) ? array_values($rules['services']) : $defaults['services'],
        ];
    }

    /**
     * Built-in deterministic attribution ruleset.
     *
     * @return array{
     *     cidrs: list<array{cidr: string, group: string, lead?: string, weight?: int}>,
     *     hostnames: list<array{pattern: string, group: string, lead?: string, weight?: int}>,
     *     tags: list<array{tag: string, group: string, lead?: string, weight?: int}>,
     *     services: list<array{service?: string, port?: int, group: string, lead?: string, weight?: int}>
     * }
     */
    public static function defaultRules(): array
    {
        return [
            'cidrs' => [
                ['cidr' => '10.20.9.0/24', 'group' => 'AI / ML Platform', 'lead' => 'ml-platform-lead', 'weight' => 45],
                ['cidr' => '10.30.0.0/16', 'group' => 'Payments SRE', 'lead' => 'payments-oncall', 'weight' => 45],
                ['cidr' => '10.40.0.0/16', 'group' => 'Data Engineering', 'lead' => 'data-eng-lead', 'weight' => 40],
                ['cidr' => '10.20.1.0/24', 'group' => 'Web Edge Operations', 'lead' => 'web-edge-lead', 'weight' => 40],
            ],
            'hostnames' => [
                ['pattern' => '/^prd-pay-/i', 'group' => 'Payments SRE', 'lead' => 'payments-oncall', 'weight' => 50],
                ['pattern' => '/^ml-gpu-/i', 'group' => 'AI / ML Platform', 'lead' => 'ml-platform-lead', 'weight' => 50],
                ['pattern' => '/^(db|pg|mysql)-/i', 'group' => 'Database Operations', 'lead' => 'dba-oncall', 'weight' => 45],
                ['pattern' => '/^(web|edge|ing)-/i', 'group' => 'Web Edge Operations', 'lead' => 'web-edge-lead', 'weight' => 40],
                ['pattern' => '/^(k8s|eks|aks)-/i', 'group' => 'Platform Kubernetes', 'lead' => 'k8s-platform-lead', 'weight' => 45],
            ],
            'tags' => [
                ['tag' => 'mz:payments', 'group' => 'Payments SRE', 'lead' => 'payments-oncall', 'weight' => 55],
                ['tag' => 'mz:ml-platform', 'group' => 'AI / ML Platform', 'lead' => 'ml-platform-lead', 'weight' => 55],
                ['tag' => 'mz:ecommerce', 'group' => 'Commerce Engineering', 'lead' => 'commerce-lead', 'weight' => 50],
                ['tag' => 'team:data', 'group' => 'Data Engineering', 'lead' => 'data-eng-lead', 'weight' => 50],
                ['tag' => 'team:security', 'group' => 'Security Operations', 'lead' => 'secops-lead', 'weight' => 50],
            ],
            'services' => [
                ['service' => 'postgresql', 'port' => 5432, 'group' => 'Database Operations', 'lead' => 'dba-oncall', 'weight' => 30],
                ['service' => 'mysql', 'port' => 3306, 'group' => 'Database Operations', 'lead' => 'dba-oncall', 'weight' => 30],
                ['service' => 'redis', 'port' => 6379, 'group' => 'Caching & Messaging', 'lead' => 'platform-cache-lead', 'weight' => 25],
                ['service' => 'nginx', 'port' => 443, 'group' => 'Web Edge Operations', 'lead' => 'web-edge-lead', 'weight' => 25],
                ['service' => 'triton', 'port' => 8080, 'group' => 'AI / ML Platform', 'lead' => 'ml-platform-lead', 'weight' => 25],
            ],
        ];
    }

    /**
     * Suggest likely owner for a NormalizedAsset.
     *
     * @return array{
     *     suggested_group: string,
     *     suggested_lead: ?string,
     *     confidence: string,
     *     confidence_score: int,
     *     matched_rules: list<string>,
     *     rationale: string
     * }
     */
    public function attributeAsset(NormalizedAsset $asset): array
    {
        return $this->evaluateSignals(
            hostname: $asset->hostname,
            ipAddresses: $asset->ipAddresses,
            tags: $asset->tags,
            runningServices: $asset->runningServices,
            openPorts: $asset->openPorts,
        );
    }

    /**
     * Suggest likely owner for a DriftFinding (extracting live telemetry metadata).
     *
     * @return array{
     *     suggested_group: string,
     *     suggested_lead: ?string,
     *     confidence: string,
     *     confidence_score: int,
     *     matched_rules: list<string>,
     *     rationale: string
     * }
     */
    public function attributeFinding(DriftFinding $finding): array
    {
        $live = isset($finding->diffs['cmdb_presence']['live']) && is_array($finding->diffs['cmdb_presence']['live'])
            ? $finding->diffs['cmdb_presence']['live']
            : [];

        $ips = [];
        if (isset($live['ip_addresses']) && is_array($live['ip_addresses'])) {
            $ips = array_map(static fn ($ip): string => (string) $ip, $live['ip_addresses']);
        }

        $tags = [];
        if (isset($finding->metadata['tags']) && is_array($finding->metadata['tags'])) {
            $tags = array_map(static fn ($t): string => strtolower(trim((string) $t)), $finding->metadata['tags']);
        } elseif (isset($live['tags']) && is_array($live['tags'])) {
            $tags = array_map(static fn ($t): string => strtolower(trim((string) $t)), $live['tags']);
        }

        $services = [];
        if (isset($live['running_services']) && is_array($live['running_services'])) {
            $services = array_map(static fn ($s): string => strtolower(trim((string) $s)), $live['running_services']);
        }

        $ports = [];
        if (isset($finding->metadata['open_ports']) && is_array($finding->metadata['open_ports'])) {
            $ports = array_map(static fn ($p): int => (int) $p, $finding->metadata['open_ports']);
        } elseif (isset($live['open_ports']) && is_array($live['open_ports'])) {
            $ports = array_map(static fn ($p): int => (int) $p, $live['open_ports']);
        }

        return $this->evaluateSignals(
            hostname: $finding->hostname,
            ipAddresses: $ips,
            tags: $tags,
            runningServices: $services,
            openPorts: $ports,
        );
    }

    /**
     * Check whether an IPv4 address belongs to an IPv4 CIDR block.
     */
    public static function ipInCidr(string $ip, string $cidr): bool
    {
        $parts = explode('/', trim($cidr), 2);
        if (count($parts) !== 2) {
            return false;
        }

        [$subnet, $prefixStr] = $parts;
        if (!ctype_digit($prefixStr)) {
            return false;
        }
        $prefix = (int) $prefixStr;
        if ($prefix < 0 || $prefix > 32) {
            return false;
        }

        $ipLong = ip2long(trim($ip));
        $subnetLong = ip2long(trim($subnet));
        if ($ipLong === false || $subnetLong === false) {
            return false;
        }

        if ($prefix === 0) {
            return true;
        }

        $mask = (-1 << (32 - $prefix)) & 0xFFFFFFFF;

        return ($ipLong & $mask) === ($subnetLong & $mask);
    }

    /**
     * @param list<string> $ipAddresses
     * @param list<string> $tags
     * @param list<string> $runningServices
     * @param list<int>    $openPorts
     * @return array{
     *     suggested_group: string,
     *     suggested_lead: ?string,
     *     confidence: string,
     *     confidence_score: int,
     *     matched_rules: list<string>,
     *     rationale: string
     * }
     */
    private function evaluateSignals(
        string $hostname,
        array $ipAddresses,
        array $tags,
        array $runningServices,
        array $openPorts,
    ): array {
        /** @var array<string, array{score: int, lead: ?string, reasons: list<string>}> $candidates */
        $candidates = [];

        $recordMatch = static function (string $group, ?string $lead, int $weight, string $reason) use (&$candidates): void {
            if (!isset($candidates[$group])) {
                $candidates[$group] = [
                    'score'   => 0,
                    'lead'    => $lead,
                    'reasons' => [],
                ];
            }
            $candidates[$group]['score'] += $weight;
            if ($candidates[$group]['lead'] === null && $lead !== null && $lead !== '') {
                $candidates[$group]['lead'] = $lead;
            }
            if (!in_array($reason, $candidates[$group]['reasons'], true)) {
                $candidates[$group]['reasons'][] = $reason;
            }
        };

        // 1. Subnet / VLAN CIDR rules.
        foreach ($this->rules['cidrs'] as $rule) {
            $cidr = (string) ($rule['cidr'] ?? '');
            $group = trim((string) ($rule['group'] ?? ''));
            if ($cidr === '' || $group === '') {
                continue;
            }
            foreach ($ipAddresses as $ip) {
                if (self::ipInCidr($ip, $cidr)) {
                    $recordMatch(
                        $group,
                        isset($rule['lead']) ? (string) $rule['lead'] : null,
                        (int) ($rule['weight'] ?? 40),
                        sprintf('IP %s matches subnet %s', $ip, $cidr)
                    );
                    break;
                }
            }
        }

        // 2. Hostname prefix / regex rules.
        $cleanHost = trim($hostname);
        if ($cleanHost !== '') {
            foreach ($this->rules['hostnames'] as $rule) {
                $pattern = (string) ($rule['pattern'] ?? '');
                $group = trim((string) ($rule['group'] ?? ''));
                if ($pattern === '' || $group === '') {
                    continue;
                }
                if (@preg_match($pattern, $cleanHost) === 1) {
                    $recordMatch(
                        $group,
                        isset($rule['lead']) ? (string) $rule['lead'] : null,
                        (int) ($rule['weight'] ?? 45),
                        sprintf('Hostname "%s" matches pattern %s', $cleanHost, $pattern)
                    );
                }
            }
        }

        // 3. Dynatrace management zone / host tags (including explicit owner:<group> tag).
        $normalizedTags = array_map(static fn (string $t): string => strtolower(trim($t)), $tags);
        foreach ($normalizedTags as $tag) {
            if (str_starts_with($tag, 'owner:') && strlen($tag) > 6) {
                $explicitOwner = trim(substr($tag, 6));
                if ($explicitOwner !== '') {
                    $recordMatch(
                        $explicitOwner,
                        null,
                        60,
                        sprintf('Explicit host tag "%s"', $tag)
                    );
                }
            }
        }
        foreach ($this->rules['tags'] as $rule) {
            $expectedTag = strtolower(trim((string) ($rule['tag'] ?? '')));
            $group = trim((string) ($rule['group'] ?? ''));
            if ($expectedTag === '' || $group === '') {
                continue;
            }
            if (in_array($expectedTag, $normalizedTags, true)) {
                $recordMatch(
                    $group,
                    isset($rule['lead']) ? (string) $rule['lead'] : null,
                    (int) ($rule['weight'] ?? 50),
                    sprintf('Dynatrace / host tag "%s"', $expectedTag)
                );
            }
        }

        // 4. Listening service / open port signature rules.
        $normalizedServices = array_map(static fn (string $s): string => strtolower(trim($s)), $runningServices);
        foreach ($this->rules['services'] as $rule) {
            $group = trim((string) ($rule['group'] ?? ''));
            if ($group === '') {
                continue;
            }
            $serviceMatch = isset($rule['service']) && $rule['service'] !== ''
                && in_array(strtolower((string) $rule['service']), $normalizedServices, true);
            $portMatch = isset($rule['port']) && (int) $rule['port'] > 0
                && in_array((int) $rule['port'], $openPorts, true);

            if ($serviceMatch || $portMatch) {
                $signal = $serviceMatch && $portMatch
                    ? sprintf('service "%s" on port %d', (string) $rule['service'], (int) $rule['port'])
                    : ($serviceMatch
                        ? sprintf('running service "%s"', (string) $rule['service'])
                        : sprintf('listening port %d', (int) $rule['port']));
                $recordMatch(
                    $group,
                    isset($rule['lead']) ? (string) $rule['lead'] : null,
                    (int) ($rule['weight'] ?? 25),
                    'Service signature: ' . $signal
                );
            }
        }

        if ($candidates === []) {
            return [
                'suggested_group'  => self::FALLBACK_GROUP,
                'suggested_lead'   => null,
                'confidence'       => self::CONFIDENCE_LOW,
                'confidence_score' => 0,
                'matched_rules'    => [],
                'rationale'        => 'No deterministic subnet, hostname, tag, or service signature matched; routed to default triage.',
            ];
        }

        // Deterministic sort: highest score desc, then alphabetical group name asc.
        uksort($candidates, static function (string $a, string $b) use ($candidates): int {
            $cmp = $candidates[$b]['score'] <=> $candidates[$a]['score'];
            return $cmp !== 0 ? $cmp : strcmp($a, $b);
        });

        $winnerGroup = (string) array_key_first($candidates);
        $winner = $candidates[$winnerGroup];
        $cappedScore = min(100, $winner['score']);

        $confidence = match (true) {
            $cappedScore >= 70 => self::CONFIDENCE_HIGH,
            $cappedScore >= 40 => self::CONFIDENCE_MEDIUM,
            default            => self::CONFIDENCE_LOW,
        };

        return [
            'suggested_group'  => $winnerGroup,
            'suggested_lead'   => $winner['lead'],
            'confidence'       => $confidence,
            'confidence_score' => $cappedScore,
            'matched_rules'    => $winner['reasons'],
            'rationale'        => implode('; ', $winner['reasons']),
        ];
    }
}
