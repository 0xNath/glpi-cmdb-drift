<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Cmdbdrift\AgentRsAdapter;
use GlpiPlugin\Cmdbdrift\DynatraceAdapter;
use GlpiPlugin\Cmdbdrift\IngestHandler;
use GlpiPlugin\Cmdbdrift\NormalizedAsset;

// --- DynatraceAdapter SSRF validation tests ---

$publicDns = static fn (string $host): array => ['34.117.59.81'];
$privateDns = static fn (string $host): array => ['10.0.0.5'];

assertSame(
    'https://abc12345.live.dynatrace.com',
    DynatraceAdapter::validateBaseUrl('https://abc12345.live.dynatrace.com/', $publicDns),
    'Valid HTTPS Dynatrace URL with public DNS must pass'
);

assertThrows(
    \InvalidArgumentException::class,
    static fn () => DynatraceAdapter::validateBaseUrl('http://abc12345.live.dynatrace.com', $publicDns),
    'HTTP scheme must be rejected'
);

assertThrows(
    \InvalidArgumentException::class,
    static fn () => DynatraceAdapter::validateBaseUrl('https://user:pass@abc12345.live.dynatrace.com', $publicDns),
    'Embedded credentials in URL must be rejected'
);

assertThrows(
    \InvalidArgumentException::class,
    static fn () => DynatraceAdapter::validateBaseUrl('https://127.0.0.1', $publicDns),
    'Loopback IPv4 must be rejected'
);

assertThrows(
    \InvalidArgumentException::class,
    static fn () => DynatraceAdapter::validateBaseUrl('https://169.254.169.254', $publicDns),
    'AWS/cloud metadata link-local IP must be rejected'
);

assertThrows(
    \InvalidArgumentException::class,
    static fn () => DynatraceAdapter::validateBaseUrl('https://[::1]', $publicDns),
    'IPv6 loopback must be rejected'
);

assertThrows(
    \InvalidArgumentException::class,
    static fn () => DynatraceAdapter::validateBaseUrl('https://internal.corp.local', $publicDns),
    '.local hostnames must be rejected'
);

assertThrows(
    \InvalidArgumentException::class,
    static fn () => DynatraceAdapter::validateBaseUrl('https://rebind.example.com', $privateDns),
    'Hostname resolving to private RFC1918 IP must be rejected'
);

// --- DynatraceAdapter normalization, relationships & pagination cap ---

$calls = 0;
$mockTransport = static function (string $url, array $headers) use (&$calls): array {
    $calls++;
    assertTrue(str_starts_with($headers['Authorization'] ?? '', 'Api-Token '), 'Authorization header must use Api-Token');

    if ($calls === 1) {
        return [
            'status' => 200,
            'body'   => (string) json_encode([
                'entities'    => [
                    [
                        'entityId'    => 'HOST-001',
                        'type'        => 'HOST',
                        'displayName' => 'app-prod-01',
                        'lastSeenTms' => 1764800000000,
                        'properties'  => [
                            'hostName'    => 'app-prod-01',
                            'dnsNames'    => ['app-prod-01.corp.example'],
                            'biosUuid'    => 'AAAA-BBBB-CCCC-0001',
                            'osType'      => 'LINUX',
                            'osVersion'   => 'Debian 12.8',
                            'cpuCores'    => 8,
                            'memoryTotal' => 17179869184, // 16384 MB
                            'ipAddress'   => ['10.10.1.10'],
                        ],
                        'tags' => [
                            ['key' => 'env', 'value' => 'production'],
                            ['key' => 'criticality', 'value' => 'tier1'],
                        ],
                        'fromRelationships' => [
                            'runsOn' => [
                                ['id' => 'PROCESS_GROUP-01', 'type' => 'PROCESS_GROUP'],
                            ],
                        ],
                    ],
                ],
                'nextPageKey' => 'PAGE2TOKEN',
            ]),
        ];
    }

    // Return infinite nextPageKey to verify hard pagination cap stops at maxPages = 2.
    return [
        'status' => 200,
        'body'   => (string) json_encode([
            'entities'    => [
                [
                    'entityId'    => 'HOST-002',
                    'type'        => 'HOST',
                    'displayName' => 'app-prod-02',
                    'lastSeenTms' => 1764800000000,
                ],
            ],
            'nextPageKey' => 'INFINITE_PAGE_TOKEN',
        ]),
    ];
};

$dt = new DynatraceAdapter(
    'https://abc12345.live.dynatrace.com',
    'dt0c01.secret',
    2,
    $mockTransport,
    $publicDns
);

$dtAssets = $dt->fetchAssets(['entity_types' => ['HOST']]);
assertSame(2, $calls, 'Pagination cap must stop after maxPages=2');
assertSame(2, count($dtAssets), 'Should normalize 2 Dynatrace hosts');
assertSame(NormalizedAsset::SOURCE_DYNATRACE, $dtAssets[0]->source, 'Source must be dynatrace');
assertSame(16384, $dtAssets[0]->ramMb, 'memoryTotal bytes must convert to MB');
assertSame('production', $dtAssets[0]->canonicalEnvironment(), 'Environment tag must be extracted');
assertSame(1764800000, $dtAssets[0]->lastSeenAt, 'lastSeenTms must convert to seconds');

$dtEdges = $dt->fetchDependencies();
assertSame(1, count($dtEdges), 'Relationship edges must be extracted');
assertSame('HOST-001', $dtEdges[0]['source'], 'Edge source must match');
assertSame('PROCESS_GROUP-01', $dtEdges[0]['target'], 'Edge target must match');

// --- AgentRsAdapter HMAC-SHA256 & normalization tests ---

$secret = 'super-secret-agent-hmac-key';
$now = 1764800000;
$payload = (string) json_encode([
    'agent_id'         => 'agent-rs-42',
    'hostname'         => 'db-prod-01',
    'fqdn'             => 'db-prod-01.corp.example',
    'serial'           => 'SN-998877',
    'uuid'             => '55555555-4444-3333-2222-111111111111',
    'os'               => ['name' => 'Debian', 'version' => '12.8'],
    'hardware'         => ['cpu_cores' => 16, 'ram_mb' => 65536],
    'ips'              => ['10.20.30.40', '10.20.30.41'],
    'running_services' => ['postgresql', 'node_exporter'],
    'open_ports'       => [5432, 9100],
    'tags'             => ['env:production', 'database'],
    'timestamp'        => $now - 30,
]);

$validSig = 'sha256=' . hash_hmac('sha256', $now . '.' . $payload, $secret);
$agentAdapter = new AgentRsAdapter($secret, 300);

assertTrue(
    AgentRsAdapter::verifySignature($payload, $validSig, $secret, $now, 300, $now + 10),
    'Valid HMAC-SHA256 signature within replay window must verify'
);

assertTrue(
    !AgentRsAdapter::verifySignature($payload . ' ', $validSig, $secret, $now, 300, $now + 10),
    'Tampered payload must fail HMAC verification'
);

assertTrue(
    !AgentRsAdapter::verifySignature($payload, $validSig, $secret, $now, 300, $now + 600),
    'Expired timestamp outside replay window must fail HMAC verification'
);

assertThrows(
    \RuntimeException::class,
    static fn () => $agentAdapter->ingestSignedPayload($payload, 'sha256=' . str_repeat('0', 64), $now, $now),
    'ingestSignedPayload must throw on invalid HMAC signature'
);

$ingested = $agentAdapter->ingestSignedPayload($payload, $validSig, $now, $now);
assertSame(1, count($ingested), 'Valid signed payload must ingest 1 asset');
assertSame('db-prod-01', $ingested[0]->hostname, 'Hostname must match');
assertSame(65536, $ingested[0]->ramMb, 'RAM MB must match');
assertSame([5432, 9100], $ingested[0]->openPorts, 'Open ports must be normalized and sorted');
assertSame(2, count($agentAdapter->fetchDependencies()), 'Running services must produce host->service edges');

// --- Live glpi-agent-rs v0.2.0 delta webhook (IngestHandler) tests ---

$handler = new IngestHandler(300);

$getRes = $handler->handle('GET', '{}', [], $secret, [], $now);
assertSame(405, $getRes['status'], 'GET on ingest webhook must return 405');

$noSecretRes = $handler->handle('POST', '{}', [], '', [], $now);
assertSame(503, $noSecretRes['status'], 'Missing HMAC secret must return 503');

$deltaBody = (string) json_encode([
    'event'     => 'inventory.delta',
    'timestamp' => $now - 5,
    'agent'     => [
        'agent_id'         => 'agent-rs-delta-01',
        'hostname'         => 'prd-pay-api-02',
        'os'               => ['name' => 'Debian', 'version' => '12.9'],
        'hardware'         => ['cpu_cores' => 8, 'ram_mb' => 16384],
        'ips'              => ['10.30.1.22'],
        'running_services' => ['nginx'],
        'open_ports'       => [443],
        'tags'             => ['env:production', 'mz:payments'],
    ],
]);
$deltaSig = 'sha256=' . hash_hmac('sha256', $now . '.' . $deltaBody, $secret);

$badSigRes = $handler->handle('POST', $deltaBody, [
    'HTTP_X_AGENT_SIGNATURE' => 'sha256=' . str_repeat('a', 64),
    'HTTP_X_AGENT_TIMESTAMP' => (string) $now,
], $secret, [], $now);
assertSame(401, $badSigRes['status'], 'Invalid HMAC signature must return 401');

$expiredRes = $handler->handle('POST', $deltaBody, [
    'HTTP_X_AGENT_SIGNATURE' => $deltaSig,
    'HTTP_X_AGENT_TIMESTAMP' => (string) ($now - 600),
], $secret, [], $now);
assertSame(401, $expiredRes['status'], 'Expired replay timestamp must return 401');

$okDelta = $handler->handle('POST', $deltaBody, [
    'HTTP_X_AGENT_SIGNATURE' => $deltaSig,
    'HTTP_X_AGENT_TIMESTAMP' => (string) $now,
], $secret, [], $now);
assertSame(200, $okDelta['status'], 'Valid signed inventory.delta must return 200');
assertSame('inventory.delta', $okDelta['body']['event'], 'Response must echo inventory.delta event');
assertSame(1, $okDelta['body']['ingested_count'], 'Must ingest 1 delta asset');
assertSame(1, $okDelta['body']['findings_by_type']['shadow_it'], 'Unmatched delta asset must be flagged as shadow_it');

$badEventBody = (string) json_encode(['event' => 'unknown.event', 'agent' => ['hostname' => 'x']]);
$badEventSig = 'sha256=' . hash_hmac('sha256', $now . '.' . $badEventBody, $secret);
$badEventRes = $handler->handle('POST', $badEventBody, [
    'X-Agent-Signature' => $badEventSig,
    'X-Agent-Timestamp' => (string) $now,
], $secret, [], $now);
assertSame(400, $badEventRes['status'], 'Unsupported event type must return 400');

finishSuite('adapters_test');
