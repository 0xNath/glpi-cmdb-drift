<?php

declare(strict_types=1);

/**
 * Minimal standalone test harness for glpi-cmdb-drift unit tests.
 */

if (!defined('READ')) {
    define('READ', 1);
}
if (!defined('UPDATE')) {
    define('UPDATE', 2);
}

spl_autoload_register(static function (string $class): void {
    $prefix = 'GlpiPlugin\\Cmdbdrift\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }

    $relative = substr($class, strlen($prefix));
    $path = dirname(__DIR__) . '/src/' . str_replace('\\', '/', $relative) . '.php';
    if (is_file($path)) {
        require_once $path;
    }
});

if (!class_exists('CommonGLPI')) {
    class CommonGLPI
    {
        public static function createTabEntry(string $text, int $nb = 0, ?string $itemtype = null, string $icon = ''): string
        {
            return $text;
        }
    }
}

$GLOBALS['__cmdbdrift_assertions'] = 0;

function assertTrue(bool $condition, string $message): void
{
    $GLOBALS['__cmdbdrift_assertions']++;
    if (!$condition) {
        fwrite(STDERR, "[FAIL] {$message}\n");
        exit(1);
    }
}

function assertSame(mixed $expected, mixed $actual, string $message): void
{
    $GLOBALS['__cmdbdrift_assertions']++;
    if ($expected !== $actual) {
        fwrite(
            STDERR,
            sprintf(
                "[FAIL] %s\n  Expected: %s\n  Actual:   %s\n",
                $message,
                var_export($expected, true),
                var_export($actual, true)
            )
        );
        exit(1);
    }
}

function assertThrows(string $expectedClass, callable $fn, string $message): void
{
    $GLOBALS['__cmdbdrift_assertions']++;
    try {
        $fn();
    } catch (\Throwable $e) {
        if ($e instanceof $expectedClass) {
            return;
        }
        fwrite(
            STDERR,
            sprintf(
                "[FAIL] %s (expected %s, got %s: %s)\n",
                $message,
                $expectedClass,
                get_class($e),
                $e->getMessage()
            )
        );
        exit(1);
    }

    fwrite(STDERR, "[FAIL] {$message} (no exception thrown, expected {$expectedClass})\n");
    exit(1);
}

function finishSuite(string $suiteName): void
{
    echo sprintf("[PASS] %s (%d assertions)\n", $suiteName, (int) $GLOBALS['__cmdbdrift_assertions']);
}
