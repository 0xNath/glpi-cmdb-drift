<?php

declare(strict_types=1);

namespace GlpiPlugin\Cmdbdrift;

/**
 * Canonical asset representation for deterministic comparison between
 * GLPI CMDB records and external discovery sources (Dynatrace, glpi-agent-rs).
 */
final class NormalizedAsset
{
    public const SOURCE_CMDB = 'glpi_cmdb';
    public const SOURCE_DYNATRACE = 'dynatrace';
    public const SOURCE_AGENT_RS = 'glpi-agent-rs';

    /** @var list<string> */
    public readonly array $ipAddresses;

    /** @var list<string> */
    public readonly array $runningServices;

    /** @var list<int> */
    public readonly array $openPorts;

    /** @var list<string> */
    public readonly array $tags;

    /** @var array<string, string> */
    public readonly array $softwareVersions;

    /**
     * @param list<string>          $ipAddresses
     * @param list<string>          $runningServices
     * @param list<int>             $openPorts
     * @param list<string>          $tags
     * @param array<string, string> $softwareVersions
     */
    public function __construct(
        public readonly string $source,
        public readonly string $externalId,
        public readonly string $hostname,
        public readonly ?string $fqdn = null,
        public readonly ?string $serial = null,
        public readonly ?string $uuid = null,
        public readonly ?string $osName = null,
        public readonly ?string $osVersion = null,
        public readonly ?int $cpuCores = null,
        public readonly ?int $ramMb = null,
        array $ipAddresses = [],
        array $runningServices = [],
        array $openPorts = [],
        array $tags = [],
        public readonly ?string $environment = null,
        public readonly ?string $criticality = null,
        public readonly string $status = 'active',
        public readonly ?int $lastSeenAt = null,
        public readonly ?string $cmdbItemtype = null,
        public readonly ?int $cmdbId = null,
        array $softwareVersions = [],
    ) {
        $this->ipAddresses = self::normalizeStringList($ipAddresses, true);
        $this->runningServices = self::normalizeStringList($runningServices, false);
        $this->openPorts = self::normalizeIntList($openPorts);
        $this->tags = self::normalizeStringList($tags, true);
        $this->softwareVersions = self::normalizeSoftwareMap($softwareVersions);
    }

    /**
     * Canonical hostname (lowercase, trimmed).
     */
    public function canonicalHostname(): string
    {
        return strtolower(trim($this->hostname));
    }

    /**
     * Canonical FQDN (lowercase, trimmed, trailing dot removed).
     */
    public function canonicalFqdn(): ?string
    {
        if ($this->fqdn === null || trim($this->fqdn) === '') {
            return null;
        }

        return rtrim(strtolower(trim($this->fqdn)), '.');
    }

    /**
     * Canonical UUID (lowercase, trimmed).
     */
    public function canonicalUuid(): ?string
    {
        if ($this->uuid === null || trim($this->uuid) === '') {
            return null;
        }

        return strtolower(trim($this->uuid));
    }

    /**
     * Canonical serial number (uppercase, trimmed).
     */
    public function canonicalSerial(): ?string
    {
        if ($this->serial === null || trim($this->serial) === '') {
            return null;
        }

        return strtoupper(trim($this->serial));
    }

    /**
     * Canonical environment label (lowercase).
     */
    public function canonicalEnvironment(): ?string
    {
        if ($this->environment !== null && trim($this->environment) !== '') {
            return strtolower(trim($this->environment));
        }

        foreach ($this->tags as $tag) {
            if (in_array($tag, ['prod', 'production', 'env:prod', 'env:production'], true)) {
                return 'production';
            }
            if (in_array($tag, ['staging', 'preprod', 'env:staging', 'env:preprod'], true)) {
                return 'staging';
            }
            if (in_array($tag, ['dev', 'development', 'env:dev'], true)) {
                return 'development';
            }
        }

        return null;
    }

    /**
     * Determine whether this asset belongs to a production environment.
     */
    public function isProduction(): bool
    {
        $env = $this->canonicalEnvironment();
        if ($env !== null && in_array($env, ['prod', 'production'], true)) {
            return true;
        }

        foreach ($this->tags as $tag) {
            if (str_contains($tag, 'prod') && !str_contains($tag, 'nonprod') && !str_contains($tag, 'preprod')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Stable identifier key for findings and deduplication.
     */
    public function assetKey(): string
    {
        if ($this->canonicalUuid() !== null) {
            return 'uuid:' . $this->canonicalUuid();
        }
        if ($this->canonicalSerial() !== null) {
            return 'serial:' . $this->canonicalSerial();
        }
        if ($this->canonicalFqdn() !== null) {
            return 'fqdn:' . $this->canonicalFqdn();
        }
        if ($this->canonicalHostname() !== '') {
            return 'host:' . $this->canonicalHostname();
        }

        return 'ext:' . strtolower($this->source) . ':' . $this->externalId;
    }

    /**
     * Ordered matching keys for deterministic reconciliation against CMDB.
     *
     * @return list<string>
     */
    public function matchKeys(): array
    {
        $keys = [];
        if ($this->canonicalUuid() !== null) {
            $keys[] = 'uuid:' . $this->canonicalUuid();
        }
        if ($this->canonicalSerial() !== null) {
            $keys[] = 'serial:' . $this->canonicalSerial();
        }
        if ($this->canonicalFqdn() !== null) {
            $keys[] = 'fqdn:' . $this->canonicalFqdn();
        }
        if ($this->canonicalHostname() !== '') {
            $keys[] = 'host:' . $this->canonicalHostname();
        }

        return $keys;
    }

    /**
     * Export as plain associative array.
     *
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'source'            => $this->source,
            'external_id'       => $this->externalId,
            'cmdb_itemtype'     => $this->cmdbItemtype,
            'cmdb_id'           => $this->cmdbId,
            'hostname'          => $this->hostname,
            'fqdn'              => $this->fqdn,
            'serial'            => $this->serial,
            'uuid'              => $this->uuid,
            'os_name'           => $this->osName,
            'os_version'        => $this->osVersion,
            'cpu_cores'         => $this->cpuCores,
            'ram_mb'            => $this->ramMb,
            'ip_addresses'      => $this->ipAddresses,
            'running_services'  => $this->runningServices,
            'open_ports'        => $this->openPorts,
            'tags'              => $this->tags,
            'environment'       => $this->canonicalEnvironment(),
            'criticality'       => $this->criticality,
            'status'            => $this->status,
            'last_seen_at'      => $this->lastSeenAt,
            'software_versions' => $this->softwareVersions,
        ];
    }

    /**
     * @param list<string> $values
     * @return list<string>
     */
    private static function normalizeStringList(array $values, bool $lowercase): array
    {
        $normalized = [];
        foreach ($values as $value) {
            $item = trim((string) $value);
            if ($lowercase) {
                $item = strtolower($item);
            }
            if ($item !== '' && !in_array($item, $normalized, true)) {
                $normalized[] = $item;
            }
        }
        sort($normalized);

        return $normalized;
    }

    /**
     * @param list<int|string> $values
     * @return list<int>
     */
    private static function normalizeIntList(array $values): array
    {
        $normalized = [];
        foreach ($values as $value) {
            $port = (int) $value;
            if ($port > 0 && $port <= 65535 && !in_array($port, $normalized, true)) {
                $normalized[] = $port;
            }
        }
        sort($normalized);

        return $normalized;
    }

    /**
     * @param array<string, mixed> $versions
     * @return array<string, string>
     */
    private static function normalizeSoftwareMap(array $versions): array
    {
        $normalized = [];
        foreach ($versions as $name => $version) {
            $key = strtolower(trim((string) $name));
            $val = trim((string) $version);
            if ($key !== '' && $val !== '') {
                $normalized[$key] = $val;
            }
        }
        ksort($normalized);

        return $normalized;
    }
}
