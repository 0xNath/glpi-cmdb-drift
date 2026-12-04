<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Cmdbdrift\ImpactAnalyzer;
use GlpiPlugin\Cmdbdrift\ImpactGraph;

$graph = new ImpactGraph();
$graph->addNode('host:db-01', ImpactGraph::TYPE_HOST, 'db-prod-01', [
    'cmdb_itemtype' => 'Computer',
    'cmdb_id'       => 42,
    'environment'   => 'production',
]);
$graph->addNode('pg:postgres', ImpactGraph::TYPE_PROCESS_GROUP, 'PostgreSQL 16', ['environment' => 'production']);
$graph->addNode('svc:orders', ImpactGraph::TYPE_SERVICE, 'Orders Service', ['environment' => 'production']);
$graph->addNode('svc:billing', ImpactGraph::TYPE_SERVICE, 'Billing Service', ['environment' => 'production']);
$graph->addNode('bs:checkout', ImpactGraph::TYPE_BUSINESS_SERVICE, 'Online Checkout', [
    'sla_tier'    => 'tier0',
    'environment' => 'production',
]);
$graph->addNode('bs:invoicing', ImpactGraph::TYPE_APPLIANCE, 'ERP Invoicing', [
    'sla_tier'    => 'tier1',
    'environment' => 'production',
]);

$graph->addEdge('host:db-01', 'pg:postgres', 'hosts');
$graph->addEdge('pg:postgres', 'svc:orders', 'serves');
$graph->addEdge('pg:postgres', 'svc:billing', 'serves');
$graph->addEdge('svc:orders', 'bs:checkout', 'supports');
$graph->addEdge('svc:billing', 'bs:invoicing', 'supports');

// Introduce a cycle to verify cycle-safe traversal does not infinite-loop!
$graph->addEdge('svc:orders', 'pg:postgres', 'healthcheck_loop');

$blast = $graph->computeDownstreamBlastRadius('host:db-01');
assertSame(6, count($blast['nodes']), 'Multi-hop blast radius must discover all 6 nodes');
assertTrue($blast['cycles_detected'] >= 1, 'Cycle must be detected and broken safely');

// Analyze a GLPI Change linked to Computer:42 and a missing CI
$analyzer = new ImpactAnalyzer($graph);
$impact = $analyzer->analyzeRecord('Change', 77, [
    ['itemtype' => 'Computer', 'items_id' => 42],
    ['itemtype' => 'Computer', 'items_id' => 9999],
]);

assertSame('Change', $impact['record_type'], 'Record type must be Change');
assertSame(77, $impact['record_id'], 'Record ID must be 77');
assertSame(['Computer:9999'], $impact['missing_cis'], 'Missing CI must be reported cleanly');
assertSame(2, count($impact['impacted_business_services']), 'Both BusinessService and Appliance must be impacted');
assertSame('tier0', $impact['highest_sla_tier'], 'Highest SLA tier must resolve to tier0');
assertTrue($impact['criticality_score'] >= 80, 'Tier0 multi-service prod impact must score >= 80');
assertSame('critical', $impact['risk_level'], 'Risk level must be critical');
assertTrue(str_contains($impact['summary'], 'Online Checkout'), 'Summary must include impacted business service name');

// Empty / missing-only Ticket must degrade cleanly with score 0
$emptyImpact = $analyzer->analyzeRecord('Ticket', 12, [
    ['itemtype' => 'Computer', 'items_id' => 404],
]);
assertSame(0, $emptyImpact['criticality_score'], 'Missing-only CI must yield score 0');
assertSame('none', $emptyImpact['highest_sla_tier'], 'Missing-only CI must yield SLA tier none');
assertSame('low', $emptyImpact['risk_level'], 'Missing-only CI must yield low risk');

finishSuite('impact_graph_test');
