<?php

declare(strict_types=1);

namespace GlpiPlugin\Cmdbdrift;

/**
 * Plugin configuration store and defaults.
 *
 * Sensitive secrets (dynatrace_api_token, agent_ws_hmac_secret) are declared
 * in Hooks::SECURED_CONFIGS so GLPI encrypts them at rest.
 */
final class Config
{
    public const CONTEXT = 'plugin:cmdbdrift';

    /** @var list<string> */
    public const SECURED_KEYS = [
        'dynatrace_api_token',
        'agent_ws_hmac_secret',
    ];

    /**
     * Default configuration values.
     *
     * @return array<string, string>
     */
    public static function defaults(): array
    {
        return [
            'dynatrace_enabled'       => '0',
            'dynatrace_base_url'      => '',
            'dynatrace_api_token'     => '',
            'dynatrace_max_pages'     => '10',
            'agent_rs_enabled'        => '1',
            'agent_ws_hmac_secret'    => '',
            'freshness_window_hours'  => '24',
            'stale_threshold_days'    => '14',
            'ignore_fields'           => '',
            'enable_changeguard'      => '1',
            'enable_warroom'          => '1',
            'enable_realtime'         => '1',
            'enable_hive'             => '0',
            'enable_siem_bridge'      => '1',
        ];
    }

    /**
     * Load configuration merged with defaults.
     *
     * @return array<string, string>
     */
    public static function getAll(): array
    {
        $defaults = self::defaults();

        if (!class_exists(\Config::class) || !method_exists(\Config::class, 'getConfigurationValues')) {
            return $defaults;
        }

        /** @var array<string, mixed> $stored */
        $stored = \Config::getConfigurationValues(self::CONTEXT);
        if (class_exists(\GLPIKey::class)) {
            $glpiKey = new \GLPIKey();
            if (method_exists($glpiKey, 'decrypt')) {
                foreach (self::SECURED_KEYS as $securedKey) {
                    if (!isset($stored[$securedKey]) || !is_string($stored[$securedKey]) || $stored[$securedKey] === '') {
                        continue;
                    }
                    try {
                        $decrypted = @$glpiKey->decrypt($stored[$securedKey]);
                        if (is_string($decrypted) && $decrypted !== '') {
                            $stored[$securedKey] = $decrypted;
                        }
                    } catch (\Throwable) {
                        // Preserve stored value if not encrypted with GLPIKey (e.g. legacy/test value).
                    }
                }
            }
        }
        $merged = $defaults;
        foreach ($defaults as $key => $defaultValue) {
            if (array_key_exists($key, $stored) && $stored[$key] !== null) {
                $merged[$key] = (string) $stored[$key];
            }
        }

        return $merged;
    }

    /**
     * Save sanitized configuration values.
     *
     * @param array<string, mixed> $input
     * @return array<string, string>
     */
    public static function save(array $input): array
    {
        $current = self::getAll();
        $toSave = [];

        foreach (self::defaults() as $key => $defaultValue) {
            if (!array_key_exists($key, $input)) {
                continue;
            }

            $raw = trim((string) $input[$key]);

            // Keep existing secret when form leaves password field empty.
            if (in_array($key, self::SECURED_KEYS, true) && $raw === '') {
                continue;
            }

            $toSave[$key] = match ($key) {
                'dynatrace_enabled',
                'agent_rs_enabled',
                'enable_changeguard',
                'enable_warroom',
                'enable_realtime',
                'enable_hive',
                'enable_siem_bridge' => ($raw === '1' || strtolower($raw) === 'true' || $raw === 'on') ? '1' : '0',
                'dynatrace_max_pages' => (string) max(1, min(DynatraceAdapter::HARD_MAX_PAGES, (int) $raw)),
                'freshness_window_hours' => (string) max(1, min(720, (int) $raw)),
                'stale_threshold_days' => (string) max(1, min(365, (int) $raw)),
                default => $raw,
            };
        }

        if ($toSave !== [] && class_exists(\Config::class) && method_exists(\Config::class, 'setConfigurationValues')) {
            \Config::setConfigurationValues(self::CONTEXT, $toSave);
        }

        return array_merge($current, $toSave);
    }

    /**
     * Parse comma/newline-separated ignore_fields into a normalized list.
     *
     * @return list<string>
     */
    public static function parseIgnoreFields(string $raw): array
    {
        if (trim($raw) === '') {
            return [];
        }

        $parts = preg_split('/[\s,;]+/', strtolower($raw)) ?: [];
        $clean = [];
        foreach ($parts as $part) {
            $part = trim($part);
            if ($part !== '' && !in_array($part, $clean, true)) {
                $clean[] = $part;
            }
        }

        return $clean;
    }
}
