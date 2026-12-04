<?php

declare(strict_types=1);

namespace GlpiPlugin\Cmdbdrift;

/**
 * OWASP CSV Formula-Injection Safe Exporter for CMDB Drift Findings & Batches.
 *
 * Neutralizes leading formula-trigger characters (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`,
 * including whitespace-prefixed formula triggers) by prefixing with a single quote (`'`)
 * before RFC 4180 CSV encoding.
 */
final class CsvExporter
{
    /** @var list<string> */
    private const FORMULA_TRIGGERS = ['=', '+', '-', '@', "\t", "\r", "\n"];

    /**
     * Sanitize a single CSV cell value against spreadsheet formula injection (OWASP).
     */
    public static function sanitizeCell(mixed $value): string
    {
        if ($value === null) {
            return '';
        }

        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }

        if (is_array($value)) {
            $str = (string) json_encode($value, JSON_UNESCAPED_SLASHES);
        } else {
            $str = (string) $value;
        }

        if ($str === '') {
            return '';
        }

        $firstChar = $str[0];
        if (in_array($firstChar, self::FORMULA_TRIGGERS, true)) {
            return "'" . $str;
        }

        // Also neutralize leading whitespace/control characters followed by a formula trigger.
        if (preg_match('/^[\x00-\x20]+[=+\-@]/', $str) === 1) {
            return "'" . $str;
        }

        return $str;
    }

    /**
     * Export drift findings to an OWASP-safe UTF-8 CSV string.
     *
     * @param list<DriftFinding> $findings
     */
    public function exportFindings(array $findings, ?OwnerAttributor $attributor = null): string
    {
        $headers = [
            'Fingerprint',
            'Hostname',
            'Asset Key',
            'Type',
            'Severity',
            'Source',
            'Status',
            'CMDB Item',
            'Suggested Owner',
            'Owner Confidence',
            'Drifted Fields',
            'Detected At',
        ];

        $rows = [$headers];
        foreach ($findings as $finding) {
            $cmdbItem = ($finding->cmdbItemtype !== null && $finding->cmdbId !== null)
                ? ($finding->cmdbItemtype . '#' . $finding->cmdbId)
                : '';

            $suggestedOwner = '';
            $ownerConfidence = '';
            if ($attributor !== null && $finding->type === DriftFinding::TYPE_SHADOW_IT) {
                $attr = $attributor->attributeFinding($finding);
                $suggestedOwner = $attr['suggested_group'];
                $ownerConfidence = $attr['confidence'];
            }

            $driftedFields = implode(', ', array_keys($finding->diffs));
            $detectedAt = $finding->detectedAt > 0
                ? gmdate('Y-m-d\TH:i:s\Z', $finding->detectedAt)
                : '';

            $rows[] = [
                $finding->fingerprint,
                $finding->hostname,
                $finding->assetKey,
                $finding->type,
                $finding->severity,
                $finding->source,
                $finding->status,
                $cmdbItem,
                $suggestedOwner,
                $ownerConfidence,
                $driftedFields,
                $detectedAt,
            ];
        }

        return self::encodeRows($rows);
    }

    /**
     * Export a ReconciliationPlanner batch plan to an OWASP-safe CSV string.
     *
     * @param array<string, mixed> $batch
     */
    public function exportBatchPlan(array $batch): string
    {
        $headers = [
            'Batch ID',
            'Batch Status',
            'Fingerprint',
            'Hostname',
            'Action',
            'Field',
            'Before (CMDB)',
            'After (Proposed)',
            'Reason',
        ];

        $batchId = (string) ($batch['batch_id'] ?? '');
        $batchStatus = (string) ($batch['status'] ?? '');
        $operations = isset($batch['operations']) && is_array($batch['operations']) ? $batch['operations'] : [];

        $rows = [$headers];
        foreach ($operations as $op) {
            if (!is_array($op)) {
                continue;
            }
            $diffs = isset($op['field_diffs']) && is_array($op['field_diffs']) ? $op['field_diffs'] : [];
            if ($diffs === []) {
                $rows[] = [
                    $batchId,
                    $batchStatus,
                    (string) ($op['fingerprint'] ?? ''),
                    (string) ($op['hostname'] ?? ''),
                    (string) ($op['action'] ?? ''),
                    '',
                    '',
                    '',
                    (string) ($op['reason'] ?? ''),
                ];
                continue;
            }

            foreach ($diffs as $diff) {
                if (!is_array($diff)) {
                    continue;
                }
                $rows[] = [
                    $batchId,
                    $batchStatus,
                    (string) ($op['fingerprint'] ?? ''),
                    (string) ($op['hostname'] ?? ''),
                    (string) ($op['action'] ?? ''),
                    (string) ($diff['field'] ?? ''),
                    $diff['before'] ?? null,
                    $diff['after'] ?? null,
                    (string) ($op['reason'] ?? ''),
                ];
            }
        }

        return self::encodeRows($rows);
    }

    /**
     * @param list<list<mixed>> $rows
     */
    private static function encodeRows(array $rows): string
    {
        $stream = fopen('php://temp', 'r+b');
        if ($stream === false) {
            throw new \RuntimeException('Unable to allocate temporary stream for CSV export.');
        }

        try {
            foreach ($rows as $row) {
                $safeRow = array_map([self::class, 'sanitizeCell'], $row);
                fputcsv($stream, $safeRow, ',', '"', '');
            }
            rewind($stream);
            $csv = stream_get_contents($stream);
            return $csv === false ? '' : $csv;
        } finally {
            fclose($stream);
        }
    }
}
