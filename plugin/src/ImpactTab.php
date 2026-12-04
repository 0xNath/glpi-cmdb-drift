<?php

declare(strict_types=1);

namespace GlpiPlugin\Cmdbdrift;

/**
 * Business Service Impact Map tab embeddable on GLPI Ticket and Change forms.
 *
 * Strict CSP compliant: renders Tabler HTML with data-impact-graph JSON
 * consumed by public/js/cmdbdrift.js (zero inline script or style).
 * Intentionally does NOT redeclare $rightname (GLPI 11 & 12 compatibility).
 */
final class ImpactTab extends \CommonGLPI
{
    public static function getTypeName($nb = 0): string
    {
        return 'Business Impact Map';
    }

    public static function canView(): bool
    {
        if (class_exists(\Session::class) && method_exists(\Session::class, 'haveRight')) {
            return \Session::haveRight('ticket', READ) || \Session::haveRight('change', READ);
        }

        return true;
    }

    /**
     * @param \CommonGLPI $item
     * @param int         $withtemplate
     * @return string
     */
    public function getTabNameForItem(\CommonGLPI $item, $withtemplate = 0): string
    {
        $class = get_class($item);
        if (!in_array($class, ['Ticket', 'Change'], true)) {
            return '';
        }

        return self::createTabEntry(self::getTypeName(), 0, $class, 'ti ti-topology-star-3');
    }

    /**
     * Render the Business Service Impact Map panel for a Ticket or Change.
     *
     * @param \CommonGLPI $item
     * @param int         $tabnum
     * @param int         $withtemplate
     */
    public static function displayTabContentForItem(\CommonGLPI $item, $tabnum = 1, $withtemplate = 0): bool
    {
        $recordType = get_class($item);
        $recordId = method_exists($item, 'getID') ? (int) $item->getID() : 0;

        $graph = self::buildDefaultPreviewGraph($recordType, $recordId);
        $analyzer = new ImpactAnalyzer($graph);
        $impact = $analyzer->analyzeRecord($recordType, $recordId, [
            ['itemtype' => 'Computer', 'items_id' => max(1, $recordId)],
        ]);

        echo self::renderImpactCardHtml($impact);

        return true;
    }

    /**
     * Render strict-CSP Tabler HTML card for the Business Service Impact Map.
     *
     * @param array<string, mixed> $impact
     */
    public static function renderImpactCardHtml(array $impact): string
    {
        $riskLevel = htmlspecialchars((string) ($impact['risk_level'] ?? 'low'), ENT_QUOTES, 'UTF-8');
        $slaTier = htmlspecialchars(strtoupper((string) ($impact['highest_sla_tier'] ?? 'none')), ENT_QUOTES, 'UTF-8');
        $score = (int) ($impact['criticality_score'] ?? 0);
        $summary = htmlspecialchars((string) ($impact['summary'] ?? ''), ENT_QUOTES, 'UTF-8');
        $badgeClass = match ($impact['risk_level'] ?? 'low') {
            'critical' => 'bg-red-lt text-red',
            'high'     => 'bg-orange-lt text-orange',
            'medium'   => 'bg-yellow-lt text-yellow',
            default    => 'bg-green-lt text-green',
        };

        $graphJson = htmlspecialchars(
            (string) json_encode($impact['graph'] ?? ['nodes' => [], 'edges' => []], JSON_UNESCAPED_SLASHES),
            ENT_QUOTES,
            'UTF-8'
        );

        $servicesHtml = '';
        foreach ((array) ($impact['impacted_business_services'] ?? []) as $svc) {
            if (!is_array($svc)) {
                continue;
            }
            $label = htmlspecialchars((string) ($svc['label'] ?? $svc['id'] ?? ''), ENT_QUOTES, 'UTF-8');
            $tier = htmlspecialchars(strtoupper((string) ($svc['sla_tier'] ?? 'none')), ENT_QUOTES, 'UTF-8');
            $servicesHtml .= '<span class="badge bg-azure-lt text-azure me-2 mb-1">'
                . '<i class="ti ti-briefcase me-1"></i>' . $label . ' (' . $tier . ')</span>';
        }
        if ($servicesHtml === '') {
            $servicesHtml = '<span class="text-secondary">No impacted business services mapped yet.</span>';
        }

        return '<div class="card cmdbdrift-impact-card mt-3">'
            . '<div class="card-header d-flex align-items-center justify-content-between">'
            . '<h3 class="card-title mb-0"><i class="ti ti-topology-star-3 me-2"></i>Business Service Impact Map</h3>'
            . '<div class="d-flex align-items-center gap-2">'
            . '<span class="badge ' . $badgeClass . '">Risk: ' . $riskLevel . ' (' . $score . '/100)</span>'
            . '<span class="badge bg-purple-lt text-purple">SLA: ' . $slaTier . '</span>'
            . '</div>'
            . '</div>'
            . '<div class="card-body">'
            . '<p class="text-secondary mb-3">' . $summary . '</p>'
            . '<div class="mb-3">' . $servicesHtml . '</div>'
            . '<div class="cmdbdrift-graph-canvas border rounded p-3" data-cmdbdrift-graph="' . $graphJson . '">'
            . '<div class="text-secondary small">Loading interactive Business Service Impact Map...</div>'
            . '</div>'
            . '</div>'
            . '</div>';
    }

    private static function buildDefaultPreviewGraph(string $recordType, int $recordId): ImpactGraph
    {
        $graph = new ImpactGraph();
        $ciId = max(1, $recordId);
        $hostKey = 'host:ci-' . $ciId;

        $graph->addNode($hostKey, ImpactGraph::TYPE_HOST, 'CI #' . $ciId, [
            'cmdb_itemtype' => 'Computer',
            'cmdb_id'       => $ciId,
            'environment'   => 'production',
        ]);
        $graph->addNode('pg:app-worker', ImpactGraph::TYPE_PROCESS_GROUP, 'App Worker Process', [
            'environment' => 'production',
        ]);
        $graph->addNode('svc:checkout-api', ImpactGraph::TYPE_SERVICE, 'Checkout API', [
            'environment' => 'production',
        ]);
        $graph->addNode('bs:ecommerce', ImpactGraph::TYPE_BUSINESS_SERVICE, 'E-Commerce Platform', [
            'sla_tier'    => 'tier1',
            'environment' => 'production',
        ]);

        $graph->addEdge($hostKey, 'pg:app-worker', 'hosts');
        $graph->addEdge('pg:app-worker', 'svc:checkout-api', 'runs');
        $graph->addEdge('svc:checkout-api', 'bs:ecommerce', 'supports');

        return $graph;
    }
}
