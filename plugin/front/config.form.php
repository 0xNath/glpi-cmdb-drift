<?php

declare(strict_types=1);

/**
 * -------------------------------------------------------------------------
 * glpi-cmdb-drift - Configuration Form (Native GLPI Tabler UI)
 * -------------------------------------------------------------------------
 */

use GlpiPlugin\Cmdbdrift\Config;
use GlpiPlugin\Cmdbdrift\DynatraceAdapter;
use GlpiPlugin\Cmdbdrift\Menu;

if (!defined('GLPI_ROOT')) {
    $glpiIncludes = dirname(__DIR__, 3) . '/inc/includes.php';
    if (is_file($glpiIncludes)) {
        require_once $glpiIncludes;
    }
}

if (class_exists('Session') && method_exists('Session', 'checkRight')) {
    \Session::checkRight('config', UPDATE);
}

$savedMessage = null;
$errorMessage = null;
$config = Config::getAll();

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST' && isset($_POST['cmdbdrift_save_config'])) {
    try {
        $baseUrl = trim((string) ($_POST['dynatrace_base_url'] ?? ''));
        if ($baseUrl !== '') {
            DynatraceAdapter::validateBaseUrl($baseUrl);
        }
        $config = Config::save($_POST);
        $savedMessage = 'CMDB Drift configuration saved.';
    } catch (\Throwable $e) {
        $errorMessage = $e->getMessage();
    }
}

if (class_exists('Html') && method_exists('Html', 'header')) {
    \Html::header('CMDB Drift Configuration', $_SERVER['PHP_SELF'] ?? '', 'config', 'plugins');
}

$csrfToken = class_exists('Session') && method_exists('Session', 'getNewCSRFToken')
    ? \Session::getNewCSRFToken()
    : '';
?>
<div class="container-xl py-3 cmdbdrift-config-page">
    <div class="d-flex align-items-center justify-content-between mb-3">
        <h2 class="page-title mb-0">
            <i class="ti ti-settings me-2"></i>CMDB Drift &amp; Impact Map Configuration
        </h2>
        <a class="btn btn-outline-secondary" href="drift.php">
            <i class="ti ti-radar-2 me-1"></i>Open Dashboard
        </a>
    </div>

    <?php if ($savedMessage !== null): ?>
        <div class="alert alert-success" role="alert"><?= htmlspecialchars($savedMessage, ENT_QUOTES, 'UTF-8') ?></div>
    <?php endif; ?>
    <?php if ($errorMessage !== null): ?>
        <div class="alert alert-danger" role="alert"><?= htmlspecialchars($errorMessage, ENT_QUOTES, 'UTF-8') ?></div>
    <?php endif; ?>

    <form method="post" class="card">
        <input type="hidden" name="_glpi_csrf_token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">
        <input type="hidden" name="cmdbdrift_save_config" value="1">
        <div class="card-body">
            <h3 class="card-title">Dynatrace Entities API v2 (Read-Only)</h3>
            <div class="row g-3 mb-4">
                <div class="col-md-6">
                    <label class="form-label" for="dynatrace_base_url">Dynatrace Tenant Base URL (HTTPS only)</label>
                    <input
                        id="dynatrace_base_url"
                        name="dynatrace_base_url"
                        type="url"
                        class="form-control"
                        placeholder="https://abc12345.live.dynatrace.com"
                        value="<?= htmlspecialchars($config['dynatrace_base_url'], ENT_QUOTES, 'UTF-8') ?>"
                    >
                </div>
                <div class="col-md-4">
                    <label class="form-label" for="dynatrace_api_token">API Token (Secured Config)</label>
                    <input
                        id="dynatrace_api_token"
                        name="dynatrace_api_token"
                        type="password"
                        class="form-control"
                        autocomplete="off"
                        placeholder="Leave blank to keep existing token"
                    >
                </div>
                <div class="col-md-2">
                    <label class="form-label" for="dynatrace_max_pages">Max Pages</label>
                    <input
                        id="dynatrace_max_pages"
                        name="dynatrace_max_pages"
                        type="number"
                        min="1"
                        max="<?= DynatraceAdapter::HARD_MAX_PAGES ?>"
                        class="form-control"
                        value="<?= htmlspecialchars($config['dynatrace_max_pages'], ENT_QUOTES, 'UTF-8') ?>"
                    >
                </div>
            </div>

            <h3 class="card-title">glpi-agent-rs Telemetry Snapshot</h3>
            <div class="row g-3 mb-4">
                <div class="col-md-6">
                    <label class="form-label" for="agent_ws_hmac_secret">HMAC-SHA256 Secret (Secured Config)</label>
                    <input
                        id="agent_ws_hmac_secret"
                        name="agent_ws_hmac_secret"
                        type="password"
                        class="form-control"
                        autocomplete="off"
                        placeholder="Leave blank to keep existing secret"
                    >
                </div>
            </div>

            <h3 class="card-title">Drift &amp; Shadow IT Thresholds</h3>
            <div class="row g-3 mb-4">
                <div class="col-md-3">
                    <label class="form-label" for="freshness_window_hours">Shadow IT Freshness (hours)</label>
                    <input
                        id="freshness_window_hours"
                        name="freshness_window_hours"
                        type="number"
                        min="1"
                        max="720"
                        class="form-control"
                        value="<?= htmlspecialchars($config['freshness_window_hours'], ENT_QUOTES, 'UTF-8') ?>"
                    >
                </div>
                <div class="col-md-3">
                    <label class="form-label" for="stale_threshold_days">Ghost CI Stale Threshold (days)</label>
                    <input
                        id="stale_threshold_days"
                        name="stale_threshold_days"
                        type="number"
                        min="1"
                        max="365"
                        class="form-control"
                        value="<?= htmlspecialchars($config['stale_threshold_days'], ENT_QUOTES, 'UTF-8') ?>"
                    >
                </div>
                <div class="col-md-6">
                    <label class="form-label" for="ignore_fields">Ignored Attributes (comma-separated)</label>
                    <input
                        id="ignore_fields"
                        name="ignore_fields"
                        type="text"
                        class="form-control"
                        placeholder="e.g. ip_addresses, software_versions"
                        value="<?= htmlspecialchars($config['ignore_fields'], ENT_QUOTES, 'UTF-8') ?>"
                    >
                </div>
            </div>
        </div>
        <div class="card-footer text-end">
            <button type="submit" class="btn btn-primary">
                <i class="ti ti-device-floppy me-1"></i>Save Configuration
            </button>
        </div>
    </form>
</div>
<?php
if (class_exists('Html') && method_exists('Html', 'footer')) {
    \Html::footer();
}
