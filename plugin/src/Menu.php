<?php

declare(strict_types=1);

namespace GlpiPlugin\Cmdbdrift;

/**
 * GLPI Assets menu entry for CMDB Drift & Shadow IT Dashboard.
 *
 * Note: Intentionally does NOT redeclare $rightname to remain compatible
 * with both GLPI 11 (untyped) and GLPI 12 (typed string).
 */
final class Menu extends \CommonGLPI
{
    public static function getMenuName(): string
    {
        return 'CMDB Drift & Impact';
    }

    public static function canView(): bool
    {
        if (class_exists(\Session::class) && method_exists(\Session::class, 'haveRight')) {
            return \Session::haveRight('computer', READ) || \Session::haveRight('config', READ);
        }

        return true;
    }

    /**
     * @return array<string, mixed>
     */
    public static function getMenuContent(): array
    {
        return [
            'title' => self::getMenuName(),
            'page'  => '/plugins/cmdbdrift/front/drift.php',
            'icon'  => 'ti ti-radar-2',
            'links' => [
                'search' => '/plugins/cmdbdrift/front/drift.php',
                'config' => '/plugins/cmdbdrift/front/config.form.php',
            ],
        ];
    }
}
