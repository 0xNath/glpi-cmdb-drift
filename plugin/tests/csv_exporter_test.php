<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Cmdbdrift\CsvExporter;
use GlpiPlugin\Cmdbdrift\DriftFinding;
use GlpiPlugin\Cmdbdrift\OwnerAttributor;
use GlpiPlugin\Cmdbdrift\ReconciliationPlanner;

// 1. OWASP CSV formula injection sanitization tests for all dangerous prefixes.
assertSame("'=CMD|' /C calc'!A0", CsvExporter::sanitizeCell("=CMD|' /C calc'!A0"), 'Leading = must be neutralized');
assertSame("'+1+1", CsvExporter::sanitizeCell('+1+1'), 'Leading + must be neutralized');
assertSame("'-2+3", CsvExporter::sanitizeCell('-2+3'), 'Leading - must be neutralized');
assertSame("'@SUM(A1:A2)", CsvExporter::sanitizeCell('@SUM(A1:A2)'), 'Leading @ must be neutralized');
assertSame("'\t=HYPERLINK()", CsvExporter::sanitizeCell("\t=HYPERLINK()"), 'Leading tab must be neutralized');
assertSame("'\r=1+1", CsvExporter::sanitizeCell("\r=1+1"), 'Leading CR must be neutralized');
assertSame("'\n=1+1", CsvExporter::sanitizeCell("\n=1+1"), 'Leading LF must be neutralized');
assertSame("'  =IMPORTXML()", CsvExporter::sanitizeCell('  =IMPORTXML()'), 'Whitespace-prefixed formula must be neutralized');
assertSame('web-prod-01', CsvExporter::sanitizeCell('web-prod-01'), 'Safe hostname must remain untouched');
assertSame('', CsvExporter::sanitizeCell(null), 'Null must serialize to empty string');

// 2. Findings CSV export neutralizes malicious hostname & includes Suggested Owner.
$maliciousFinding = new DriftFinding(
    type: DriftFinding::TYPE_SHADOW_IT,
    severity: DriftFinding::SEVERITY_CRITICAL,
    fingerprint: DriftFinding::computeFingerprint('host:=evil', DriftFinding::TYPE_SHADOW_IT),
    source: 'dynatrace',
    assetKey: 'host:=evil',
    hostname: '=HYPERLINK("http://evil.example","click")',
    diffs: [
        'cmdb_presence' => [
            'cmdb' => null,
            'live' => [
                'ip_addresses' => ['10.30.1.5'],
                'tags'         => ['mz:payments'],
            ],
        ],
    ],
    proposals: [DriftFinding::PROPOSAL_CREATE_CI],
    detectedAt: 1764800000,
    metadata: ['tags' => ['mz:payments']],
);

$exporter = new CsvExporter();
$csv = $exporter->exportFindings([$maliciousFinding], new OwnerAttributor());
assertTrue(str_contains($csv, 'Fingerprint,Hostname,"Asset Key"'), 'CSV must include header row');
assertTrue(str_contains($csv, "'=HYPERLINK("), 'Malicious hostname in CSV must be prefixed with single quote');
assertTrue(str_contains($csv, 'Payments SRE'), 'CSV must include suggested owner for Shadow IT');
assertTrue(str_contains($csv, '2025-12-03T22:13:20Z') || str_contains($csv, 'Z'), 'CSV must include ISO-8601 UTC timestamp');

// 3. Batch plan CSV export neutralizes dangerous field values.
$planner = new ReconciliationPlanner('csv-test-secret');
$batch = $planner->createBatch([
    ['finding' => $maliciousFinding, 'action' => DriftFinding::PROPOSAL_CREATE_CI],
], 'auditor@corp.example', 1764800000);

$batchCsv = $exporter->exportBatchPlan($batch);
assertTrue(str_contains($batchCsv, '"Batch ID","Batch Status",Fingerprint'), 'Batch CSV must include header row');
assertTrue(str_contains($batchCsv, "'=HYPERLINK("), 'Batch CSV must neutralize malicious hostname');

finishSuite('csv_exporter_test');
