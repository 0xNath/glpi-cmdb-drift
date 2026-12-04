<?php

declare(strict_types=1);

/**
 * -------------------------------------------------------------------------
 * glpi-cmdb-drift - Install and uninstall hooks
 * -------------------------------------------------------------------------
 */

use GlpiPlugin\Cmdbdrift\Config;

/**
 * Install plugin tables and default configuration.
 */
function plugin_cmdbdrift_install(): bool
{
    global $DB;

    if (isset($DB) && is_object($DB) && method_exists($DB, 'tableExists') && method_exists($DB, 'doQuery')) {
        $charset = class_exists('DBConnection') && method_exists('DBConnection', 'getDefaultCharset')
            ? \DBConnection::getDefaultCharset()
            : 'utf8mb4';
        $collation = class_exists('DBConnection') && method_exists('DBConnection', 'getDefaultCollation')
            ? \DBConnection::getDefaultCollation()
            : 'utf8mb4_unicode_ci';

        if (!$DB->tableExists('glpi_plugin_cmdbdrift_findings')) {
            $DB->doQuery(
                "CREATE TABLE `glpi_plugin_cmdbdrift_findings` (
                    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
                    `fingerprint` CHAR(64) NOT NULL,
                    `finding_type` VARCHAR(32) NOT NULL,
                    `severity` VARCHAR(16) NOT NULL,
                    `status` VARCHAR(24) NOT NULL DEFAULT 'open',
                    `source` VARCHAR(64) NOT NULL,
                    `asset_key` VARCHAR(255) NOT NULL,
                    `cmdb_itemtype` VARCHAR(100) DEFAULT NULL,
                    `cmdb_items_id` INT UNSIGNED DEFAULT NULL,
                    `hostname` VARCHAR(255) NOT NULL DEFAULT '',
                    `diffs_json` LONGTEXT DEFAULT NULL,
                    `proposals_json` LONGTEXT DEFAULT NULL,
                    `metadata_json` LONGTEXT DEFAULT NULL,
                    `first_seen_at` TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
                    `last_seen_at` TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (`id`),
                    UNIQUE KEY `uniq_fingerprint` (`fingerprint`),
                    KEY `idx_type_severity` (`finding_type`, `severity`),
                    KEY `idx_status` (`status`),
                    KEY `idx_cmdb_item` (`cmdb_itemtype`, `cmdb_items_id`)
                ) ENGINE=InnoDB DEFAULT CHARSET={$charset} COLLATE={$collation}"
            );
        }

        if (!$DB->tableExists('glpi_plugin_cmdbdrift_reconciliations')) {
            $DB->doQuery(
                "CREATE TABLE `glpi_plugin_cmdbdrift_reconciliations` (
                    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
                    `finding_fingerprint` CHAR(64) NOT NULL,
                    `action` VARCHAR(32) NOT NULL,
                    `approver` VARCHAR(255) NOT NULL,
                    `reason` TEXT DEFAULT NULL,
                    `payload_json` LONGTEXT DEFAULT NULL,
                    `applied_at` TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (`id`),
                    KEY `idx_fingerprint` (`finding_fingerprint`),
                    KEY `idx_applied_at` (`applied_at`)
                ) ENGINE=InnoDB DEFAULT CHARSET={$charset} COLLATE={$collation}"
            );
        }

        if (!$DB->tableExists('glpi_plugin_cmdbdrift_edges')) {
            $DB->doQuery(
                "CREATE TABLE `glpi_plugin_cmdbdrift_edges` (
                    `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
                    `source_node` VARCHAR(191) NOT NULL,
                    `target_node` VARCHAR(191) NOT NULL,
                    `relation_type` VARCHAR(64) NOT NULL,
                    `source_system` VARCHAR(64) NOT NULL DEFAULT 'manual',
                    `updated_at` TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (`id`),
                    UNIQUE KEY `uniq_edge` (`source_node`, `target_node`, `relation_type`)
                ) ENGINE=InnoDB DEFAULT CHARSET={$charset} COLLATE={$collation}"
            );
        }
    }

    if (class_exists('Config') && method_exists('Config', 'setConfigurationValues')) {
        \Config::setConfigurationValues(Config::CONTEXT, Config::defaults());
    }

    return true;
}

/**
 * Uninstall plugin tables and configuration.
 */
function plugin_cmdbdrift_uninstall(): bool
{
    global $DB;

    $tables = [
        'glpi_plugin_cmdbdrift_reconciliations',
        'glpi_plugin_cmdbdrift_findings',
        'glpi_plugin_cmdbdrift_edges',
    ];

    if (isset($DB) && is_object($DB) && method_exists($DB, 'tableExists') && method_exists($DB, 'doQuery')) {
        foreach ($tables as $table) {
            if ($DB->tableExists($table)) {
                $DB->doQuery("DROP TABLE `{$table}`");
            }
        }
    }

    if (class_exists('Config') && method_exists('Config', 'deleteConfigurationValues')) {
        \Config::deleteConfigurationValues(Config::CONTEXT, array_keys(Config::defaults()));
    }

    return true;
}
