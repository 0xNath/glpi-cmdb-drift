<?php

declare(strict_types=1);

/**
 * -------------------------------------------------------------------------
 * glpi-cmdb-drift - CMDB Drift, Shadow IT & Business Service Impact Map
 * -------------------------------------------------------------------------
 *
 * LICENSE
 *
 * This file is part of glpi-cmdb-drift.
 *
 * glpi-cmdb-drift is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * glpi-cmdb-drift is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 * -------------------------------------------------------------------------
 */

use Glpi\Plugin\Hooks;
use GlpiPlugin\Cmdbdrift\Config;
use GlpiPlugin\Cmdbdrift\ImpactTab;
use GlpiPlugin\Cmdbdrift\Menu;

define('PLUGIN_CMDBDRIFT_VERSION', '0.2.0');
define('PLUGIN_CMDBDRIFT_MIN_GLPI', '11.0.0');
define('PLUGIN_CMDBDRIFT_MAX_GLPI', '12.0.99');
define('PLUGIN_CMDBDRIFT_MIN_PHP', '8.2.0');

// Minimal PSR-4 autoloader fallback when vendor/autoload.php is not generated.
spl_autoload_register(static function (string $class): void {
    $prefix = 'GlpiPlugin\\Cmdbdrift\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }

    $relative = substr($class, strlen($prefix));
    $path = __DIR__ . '/src/' . str_replace('\\', '/', $relative) . '.php';
    if (is_file($path)) {
        require_once $path;
    }
});

/**
 * Initialize plugin hooks (fail-open on GLPI 11 & 12).
 */
function plugin_init_cmdbdrift(): void
{
    global $PLUGIN_HOOKS;

    // GLPI 11 compatibility: Hooks::CSRF_COMPLIANT was removed in GLPI 12.
    if (defined(Hooks::class . '::CSRF_COMPLIANT')) {
        $PLUGIN_HOOKS[constant(Hooks::class . '::CSRF_COMPLIANT')]['cmdbdrift'] = true;
    }

    // Protect API tokens and HMAC secrets using GLPI secured configs.
    if (defined(Hooks::class . '::SECURED_CONFIGS')) {
        $PLUGIN_HOOKS[Hooks::SECURED_CONFIGS]['cmdbdrift'] = Config::SECURED_KEYS;
    }

    // Fail-open: never break GLPI boot if a runtime class is unavailable.
    try {
        if (class_exists('Plugin') && method_exists('Plugin', 'isPluginActive')) {
            if (!\Plugin::isPluginActive('cmdbdrift')) {
                return;
            }
        }

        if (defined(Hooks::class . '::CONFIG_PAGE')) {
            $PLUGIN_HOOKS[Hooks::CONFIG_PAGE]['cmdbdrift'] = 'front/config.form.php';
        }

        if (defined(Hooks::class . '::MENU_TOADD')) {
            $PLUGIN_HOOKS[Hooks::MENU_TOADD]['cmdbdrift'] = [
                'assets' => Menu::class,
            ];
        }

        if (defined(Hooks::class . '::ADD_CSS')) {
            $PLUGIN_HOOKS[Hooks::ADD_CSS]['cmdbdrift'] = [
                'css/cmdbdrift.css',
            ];
        }

        if (defined(Hooks::class . '::ADD_JAVASCRIPT')) {
            $PLUGIN_HOOKS[Hooks::ADD_JAVASCRIPT]['cmdbdrift'] = [
                'js/cmdbdrift.js',
            ];
        }

        if (class_exists('Plugin') && method_exists('Plugin', 'registerClass')) {
            \Plugin::registerClass(ImpactTab::class, [
                'addtabon' => ['Ticket', 'Change'],
            ]);
        }

        // GLPI 12 Firewall: allow HMAC-SHA256 authenticated glpi-agent-rs delta webhooks on front/ingest.php.
        if (
            class_exists(\Glpi\Http\Firewall::class)
            && method_exists(\Glpi\Http\Firewall::class, 'addPluginStrategyForLegacyScripts')
            && defined(\Glpi\Http\Firewall::class . '::STRATEGY_NO_CHECK')
        ) {
            \Glpi\Http\Firewall::addPluginStrategyForLegacyScripts(
                'cmdbdrift',
                '#^/front/ingest\.php$#',
                \Glpi\Http\Firewall::STRATEGY_NO_CHECK
            );
        }
    } catch (\Throwable $e) {
        // Fail-open: log quietly if possible without crashing GLPI.
        if (function_exists('error_log')) {
            error_log('[cmdbdrift] init fail-open: ' . $e->getMessage());
        }
    }
}

/**
 * Plugin metadata for GLPI Plugin Manager.
 *
 * @return array<string, mixed>
 */
function plugin_version_cmdbdrift(): array
{
    return [
        'name'           => 'CMDB Drift & Impact Map',
        'version'        => PLUGIN_CMDBDRIFT_VERSION,
        'author'         => '0xNath',
        'license'        => 'GPL-3.0-or-later',
        'homepage'       => 'https://github.com/0xNath/glpi-cmdb-drift',
        'requirements'   => [
            'glpi' => [
                'min' => PLUGIN_CMDBDRIFT_MIN_GLPI,
                'max' => PLUGIN_CMDBDRIFT_MAX_GLPI,
            ],
            'php' => [
                'min' => PLUGIN_CMDBDRIFT_MIN_PHP,
            ],
        ],
    ];
}

/**
 * Check prerequisites before enabling the plugin.
 */
function plugin_cmdbdrift_check_prerequisites(): bool
{
    if (version_compare(PHP_VERSION, PLUGIN_CMDBDRIFT_MIN_PHP, '<')) {
        return false;
    }

    if (defined('GLPI_VERSION')) {
        $glpiVersion = (string) constant('GLPI_VERSION');
        if (
            version_compare($glpiVersion, PLUGIN_CMDBDRIFT_MIN_GLPI, '<')
            || version_compare($glpiVersion, PLUGIN_CMDBDRIFT_MAX_GLPI, '>')
        ) {
            return false;
        }
    }

    return true;
}

/**
 * Check plugin configuration.
 */
function plugin_cmdbdrift_check_config(bool $verbose = false): bool
{
    return true;
}
