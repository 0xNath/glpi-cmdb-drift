<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Cmdbdrift\DriftFinding;
use GlpiPlugin\Cmdbdrift\NormalizedAsset;
use GlpiPlugin\Cmdbdrift\OwnerAttributor;

$attributor = new OwnerAttributor();

// 1. IPv4 CIDR helper checks.
assertTrue(OwnerAttributor::ipInCidr('10.20.9.55', '10.20.9.0/24'), '10.20.9.55 must match 10.20.9.0/24');
assertTrue(!OwnerAttributor::ipInCidr('10.20.8.55', '10.20.9.0/24'), '10.20.8.55 must not match 10.20.9.0/24');
assertTrue(!OwnerAttributor::ipInCidr('not-an-ip', '10.20.9.0/24'), 'Invalid IP must return false');

// 2. Multi-signal high-confidence attribution (hostname + CIDR + Dynatrace management zone).
$paymentsAsset = new NormalizedAsset(
    source: NormalizedAsset::SOURCE_DYNATRACE,
    externalId: 'HOST-PAY-99',
    hostname: 'prd-pay-ledger-03',
    ipAddresses: ['10.30.4.12'],
    tags: ['env:production', 'mz:payments'],
    openPorts: [443],
);

$payAttr = $attributor->attributeAsset($paymentsAsset);
assertSame('Payments SRE', $payAttr['suggested_group'], 'Payments signals must attribute to Payments SRE');
assertSame('payments-oncall', $payAttr['suggested_lead'], 'Payments lead must be populated');
assertSame(OwnerAttributor::CONFIDENCE_HIGH, $payAttr['confidence'], 'Multiple aligned signals must yield high confidence');
assertSame(100, $payAttr['confidence_score'], 'Combined score must cap at 100');
assertTrue(str_contains($payAttr['rationale'], '10.30.0.0/16'), 'Rationale must mention CIDR match');
assertTrue(str_contains($payAttr['rationale'], 'mz:payments'), 'Rationale must mention management zone tag');

// 3. Service / port signature attribution.
$dbShadow = new NormalizedAsset(
    source: NormalizedAsset::SOURCE_AGENT_RS,
    externalId: 'agent-unknown-db',
    hostname: 'srv-unknown-42',
    ipAddresses: ['192.168.99.10'],
    runningServices: ['postgresql'],
    openPorts: [5432],
);
$dbAttr = $attributor->attributeAsset($dbShadow);
assertSame('Database Operations', $dbAttr['suggested_group'], 'PostgreSQL/5432 must attribute to Database Operations');
assertSame(OwnerAttributor::CONFIDENCE_LOW, $dbAttr['confidence'], 'Single service signature alone yields low confidence');
assertTrue(str_contains($dbAttr['rationale'], 'postgresql'), 'Rationale must mention service signature');

// 4. Attribute directly from a DriftFinding (extracting live diff + metadata).
$mlFinding = new DriftFinding(
    type: DriftFinding::TYPE_SHADOW_IT,
    severity: DriftFinding::SEVERITY_CRITICAL,
    fingerprint: DriftFinding::computeFingerprint('host:ml-gpu-shadow-01', DriftFinding::TYPE_SHADOW_IT),
    source: NormalizedAsset::SOURCE_DYNATRACE,
    assetKey: 'host:ml-gpu-shadow-01',
    hostname: 'ml-gpu-shadow-01',
    diffs: [
        'cmdb_presence' => [
            'cmdb' => null,
            'live' => [
                'ip_addresses'     => ['10.20.9.55'],
                'running_services' => ['triton'],
                'open_ports'       => [22, 8080],
                'tags'             => ['mz:ml-platform'],
            ],
        ],
    ],
    metadata: [
        'open_ports' => [22, 8080],
        'tags'       => ['mz:ml-platform'],
    ],
);
$mlAttr = $attributor->attributeFinding($mlFinding);
assertSame('AI / ML Platform', $mlAttr['suggested_group'], 'Shadow IT finding must attribute to AI / ML Platform');
assertSame(OwnerAttributor::CONFIDENCE_HIGH, $mlAttr['confidence'], 'CIDR + hostname + MZ + service must yield high confidence');

// 5. Fallback when no signal matches.
$unknownAsset = new NormalizedAsset(
    source: NormalizedAsset::SOURCE_AGENT_RS,
    externalId: 'agent-mystery',
    hostname: 'mystery-box-01',
    ipAddresses: ['172.16.250.10'],
);
$fallback = $attributor->attributeAsset($unknownAsset);
assertSame(OwnerAttributor::FALLBACK_GROUP, $fallback['suggested_group'], 'Unmatched asset must fall back to triage group');
assertSame(OwnerAttributor::CONFIDENCE_LOW, $fallback['confidence'], 'Fallback must have low confidence');
assertSame(0, $fallback['confidence_score'], 'Fallback score must be 0');

// 6. Custom rules override defaults cleanly.
$customAttributor = new OwnerAttributor([
    'hostnames' => [
        ['pattern' => '/^fin-erp-/i', 'group' => 'Finance ERP Team', 'lead' => 'erp-lead', 'weight' => 80],
    ],
]);
$erpAttr = $customAttributor->attributeAsset(new NormalizedAsset(
    source: NormalizedAsset::SOURCE_AGENT_RS,
    externalId: 'agent-erp',
    hostname: 'fin-erp-01',
));
assertSame('Finance ERP Team', $erpAttr['suggested_group'], 'Custom hostname rule must match');
assertSame(OwnerAttributor::CONFIDENCE_HIGH, $erpAttr['confidence'], 'Weight 80 must yield high confidence');

finishSuite('owner_attributor_test');
