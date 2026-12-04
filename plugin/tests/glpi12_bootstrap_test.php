<?php

declare(strict_types=1);

/**
 * GLPI 12 bootstrap regression test:
 * - Verifies plugin_init_cmdbdrift() succeeds cleanly when Glpi\Plugin\Hooks::CSRF_COMPLIANT is NOT defined.
 * - Verifies Hooks::SECURED_CONFIGS registers API tokens and HMAC secret.
 * - Verifies CommonGLPI subclasses (Menu, ImpactTab) do NOT redeclare $rightname.
 */

namespace Glpi\Plugin {
    if (!class_exists(Hooks::class)) {
        // Simulate GLPI 12 Hooks class: CSRF_COMPLIANT intentionally omitted!
        final class Hooks
        {
            public const SECURED_CONFIGS = 'secured_configs';
            public const CONFIG_PAGE     = 'config_page';
            public const MENU_TOADD      = 'menu_toadd';
            public const ADD_CSS         = 'add_css';
            public const ADD_JAVASCRIPT  = 'add_javascript';
        }
    }
}

namespace Glpi\Http {
    if (!class_exists(Firewall::class)) {
        final class Firewall
        {
            public const STRATEGY_NO_CHECK = 'no_check';

            /** @var list<array{plugin: string, pattern: string, strategy: string}> */
            public static array $strategies = [];

            public static function addPluginStrategyForLegacyScripts(
                string $pluginKey,
                string $pattern,
                string $strategy,
            ): void {
                self::$strategies[] = [
                    'plugin'   => $pluginKey,
                    'pattern'  => $pattern,
                    'strategy' => $strategy,
                ];
            }
        }
    }
}

namespace {
    if (!class_exists('Config', false)) {
        final class Config
        {
            /** @var array<string, array<string, mixed>> */
            public static array $store = [];

            /** @return array<string, mixed> */
            public static function getConfigurationValues(string $context): array
            {
                return self::$store[$context] ?? [];
            }

            /** @param array<string, mixed> $values */
            public static function setConfigurationValues(string $context, array $values): void
            {
                self::$store[$context] = array_merge(self::$store[$context] ?? [], $values);
            }
        }
    }

    if (!class_exists('GLPIKey', false)) {
        final class GLPIKey
        {
            public function decrypt(?string $value): ?string
            {
                if ($value === null || $value === '') {
                    return $value;
                }
                return str_starts_with($value, 'ENC:') ? substr($value, 4) : '';
            }
        }
    }

    require_once __DIR__ . '/bootstrap.php';

    if (!class_exists('Plugin')) {
        class Plugin
        {
            /** @var list<array{class: string, options: array<string, mixed>}> */
            public static array $registered = [];

            public static function isPluginActive(string $key): bool
            {
                return $key === 'cmdbdrift';
            }

            /** @param array<string, mixed> $options */
            public static function registerClass(string $class, array $options = []): void
            {
                self::$registered[] = ['class' => $class, 'options' => $options];
            }
        }
    }

    require_once dirname(__DIR__) . '/setup.php';

    // 1. Verify CSRF_COMPLIANT is NOT defined on our GLPI 12 Hooks stub.
    assertTrue(
        !defined(\Glpi\Plugin\Hooks::class . '::CSRF_COMPLIANT'),
        'GLPI 12 stub must not define Hooks::CSRF_COMPLIANT'
    );

    // 2. Run plugin_init_cmdbdrift() and ensure it succeeds without fatal error.
    $GLOBALS['PLUGIN_HOOKS'] = [];
    plugin_init_cmdbdrift();

    assertSame(
        ['dynatrace_api_token', 'agent_ws_hmac_secret'],
        $GLOBALS['PLUGIN_HOOKS'][\Glpi\Plugin\Hooks::SECURED_CONFIGS]['cmdbdrift'] ?? null,
        'Hooks::SECURED_CONFIGS must register dynatrace_api_token and agent_ws_hmac_secret'
    );

    assertSame(
        'front/config.form.php',
        $GLOBALS['PLUGIN_HOOKS'][\Glpi\Plugin\Hooks::CONFIG_PAGE]['cmdbdrift'] ?? null,
        'Hooks::CONFIG_PAGE must be registered'
    );

    assertSame(
        ['css/cmdbdrift.css'],
        $GLOBALS['PLUGIN_HOOKS'][\Glpi\Plugin\Hooks::ADD_CSS]['cmdbdrift'] ?? null,
        'Hooks::ADD_CSS must register cmdbdrift.css'
    );

    assertSame(
        ['js/cmdbdrift.js'],
        $GLOBALS['PLUGIN_HOOKS'][\Glpi\Plugin\Hooks::ADD_JAVASCRIPT]['cmdbdrift'] ?? null,
        'Hooks::ADD_JAVASCRIPT must register cmdbdrift.js'
    );

    assertSame(1, count(\Plugin::$registered), 'ImpactTab must be registered via Plugin::registerClass');
    assertSame(
        ['Ticket', 'Change'],
        \Plugin::$registered[0]['options']['addtabon'] ?? null,
        'ImpactTab must attach to Ticket and Change'
    );

    assertSame(
        1,
        count(\Glpi\Http\Firewall::$strategies),
        'GLPI 12 Firewall strategy must be registered for front/ingest.php'
    );
    assertSame(
        [
            'plugin'   => 'cmdbdrift',
            'pattern'  => '#^/front/ingest\.php$#',
            'strategy' => \Glpi\Http\Firewall::STRATEGY_NO_CHECK,
        ],
        \Glpi\Http\Firewall::$strategies[0] ?? null,
        'Firewall strategy must target cmdbdrift front/ingest.php with STRATEGY_NO_CHECK'
    );

    // 3. Verify plugin_version_cmdbdrift() metadata.
    $meta = plugin_version_cmdbdrift();
    assertSame('0.2.0', $meta['version'], 'Plugin version must be 0.2.0');
    assertSame('11.0.0', $meta['requirements']['glpi']['min'], 'Min GLPI must be 11.0.0');
    assertSame('12.0.99', $meta['requirements']['glpi']['max'], 'Max GLPI must be 12.0.99');
    assertSame('8.2.0', $meta['requirements']['php']['min'], 'Min PHP must be 8.2.0');
    assertSame('GPL-3.0-or-later', $meta['license'], 'License must be GPL-3.0-or-later');

    // 4. Verify Menu and ImpactTab do NOT redeclare $rightname.
    foreach ([\GlpiPlugin\Cmdbdrift\Menu::class, \GlpiPlugin\Cmdbdrift\ImpactTab::class] as $cls) {
        $ref = new \ReflectionClass($cls);
        assertTrue(
            !$ref->hasProperty('rightname'),
            "{$cls} must not redeclare \$rightname"
        );
    }

    // 5. Verify Config::getAll() decrypts SECURED_CONFIGS via GLPIKey and falls back on plaintext.
    \Config::setConfigurationValues(\GlpiPlugin\Cmdbdrift\Config::CONTEXT, [
        'dynatrace_api_token'  => 'ENC:dt0c01.cmdb-secret',
        'agent_ws_hmac_secret' => 'plaintext-hmac-secret',
        'dynatrace_base_url'   => 'https://tenant.live.dynatrace.com',
    ]);
    $loadedCfg = \GlpiPlugin\Cmdbdrift\Config::getAll();
    assertSame('dt0c01.cmdb-secret', $loadedCfg['dynatrace_api_token'], 'dynatrace_api_token must be decrypted via GLPIKey');
    assertSame('plaintext-hmac-secret', $loadedCfg['agent_ws_hmac_secret'], 'Plaintext fallback must work for agent_ws_hmac_secret');
    assertSame('https://tenant.live.dynatrace.com', $loadedCfg['dynatrace_base_url'], 'Non-secured config must remain untouched');

    finishSuite('glpi12_bootstrap_test');
}
