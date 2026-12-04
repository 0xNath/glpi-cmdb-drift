<?php

declare(strict_types=1);

/**
 * -------------------------------------------------------------------------
 * glpi-cmdb-drift - Live glpi-agent-rs v0.2.0 Delta Webhook Endpoint
 * -------------------------------------------------------------------------
 *
 * Accepts HMAC-SHA256 signed `inventory.delta` and `cmdb_snapshot` payloads
 * from `glpi-agent-rs` (`X-Agent-Signature`, `X-Agent-Timestamp`).
 *
 * Registered in setup.php with GLPI 12 Firewall::STRATEGY_NO_CHECK so
 * authenticated machine-to-machine webhooks bypass browser session checks
 * while enforcing strict constant-time HMAC verification and replay protection.
 */

use GlpiPlugin\Cmdbdrift\Config;
use GlpiPlugin\Cmdbdrift\IngestHandler;

if (!defined('GLPI_ROOT')) {
    $glpiIncludes = dirname(__DIR__, 3) . '/inc/includes.php';
    if (is_file($glpiIncludes)) {
        require_once $glpiIncludes;
    }
}

header('Content-Type: application/json; charset=UTF-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');

$config = Config::getAll();
if (($config['agent_rs_enabled'] ?? '1') !== '1') {
    http_response_code(503);
    echo json_encode(['error' => 'glpi-agent-rs ingestion is disabled.'], JSON_UNESCAPED_SLASHES);
    exit;
}

$rawBody = file_get_contents('php://input');
if ($rawBody === false) {
    $rawBody = '';
}

$handler = new IngestHandler();
$response = $handler->handle(
    method: (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'),
    rawBody: $rawBody,
    headers: $_SERVER,
    hmacSecret: (string) ($config['agent_ws_hmac_secret'] ?? ''),
);

http_response_code($response['status']);
echo json_encode($response['body'], JSON_UNESCAPED_SLASHES);
