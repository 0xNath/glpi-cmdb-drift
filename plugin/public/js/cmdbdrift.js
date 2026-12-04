'use strict';

/**
 * glpi-cmdb-drift client script.
 * Strict CSP compliant: no inline scripts, no eval, safe DOM/SVG node creation only.
 */
(function () {
    const SVG_NS = 'http://www.w3.org/2000/svg';

    function initFilters() {
        const selects = document.querySelectorAll('[data-cmdbdrift-filter]');
        if (!selects.length) {
            return;
        }

        const applyFilters = () => {
            const active = {};
            selects.forEach((el) => {
                const key = el.getAttribute('data-cmdbdrift-filter');
                if (key) {
                    active[key] = el.value || '';
                }
            });

            document.querySelectorAll('[data-cmdbdrift-row="1"]').forEach((row) => {
                let visible = true;
                Object.keys(active).forEach((key) => {
                    if (active[key] && row.getAttribute('data-' + key) !== active[key]) {
                        visible = false;
                    }
                });
                row.classList.toggle('d-none', !visible);
            });
        };

        selects.forEach((el) => el.addEventListener('change', applyFilters));
    }

    function formatValue(val) {
        if (val === null || val === undefined) {
            return '—';
        }
        if (typeof val === 'object') {
            return JSON.stringify(val);
        }
        return String(val);
    }

    function initHealthGauges() {
        document.querySelectorAll('[data-cmdbdrift-gauge-score]').forEach((host) => {
            const rawScore = parseFloat(host.getAttribute('data-cmdbdrift-gauge-score') || '0');
            const score = Number.isFinite(rawScore) ? Math.max(0, Math.min(100, rawScore)) : 0;
            const radius = 34;
            const circumference = 2 * Math.PI * radius;
            const dashOffset = circumference * (1 - score / 100);

            while (host.firstChild) {
                host.removeChild(host.firstChild);
            }

            const svg = document.createElementNS(SVG_NS, 'svg');
            svg.setAttribute('class', 'cmdbdrift-gauge-svg');
            svg.setAttribute('viewBox', '0 0 84 84');
            svg.setAttribute('role', 'img');
            svg.setAttribute('aria-label', 'CMDB Accuracy Score ' + Math.round(score) + ' out of 100');

            const track = document.createElementNS(SVG_NS, 'circle');
            track.setAttribute('class', 'cmdbdrift-gauge-track');
            track.setAttribute('cx', '42');
            track.setAttribute('cy', '42');
            track.setAttribute('r', String(radius));
            svg.appendChild(track);

            const tone = score >= 80 ? 'good' : (score >= 55 ? 'warn' : 'danger');
            const arc = document.createElementNS(SVG_NS, 'circle');
            arc.setAttribute('class', 'cmdbdrift-gauge-arc cmdbdrift-gauge-arc--' + tone);
            arc.setAttribute('cx', '42');
            arc.setAttribute('cy', '42');
            arc.setAttribute('r', String(radius));
            arc.setAttribute('stroke-dasharray', circumference.toFixed(2));
            arc.setAttribute('stroke-dashoffset', dashOffset.toFixed(2));
            svg.appendChild(arc);

            const text = document.createElementNS(SVG_NS, 'text');
            text.setAttribute('class', 'cmdbdrift-gauge-label');
            text.setAttribute('x', '42');
            text.setAttribute('y', '47');
            text.setAttribute('text-anchor', 'middle');
            text.textContent = String(Math.round(score));
            svg.appendChild(text);

            host.appendChild(svg);
        });
    }

    function initBatchDrawer() {
        const checkboxes = Array.from(document.querySelectorAll('[data-cmdbdrift-select="1"]'));
        const selectAll = document.getElementById('cmdbdrift-select-all');
        const previewBtn = document.getElementById('cmdbdrift-batch-preview-btn');
        const countEl = document.getElementById('cmdbdrift-batch-count');
        const drawer = document.getElementById('cmdbdrift-batch-drawer');
        const closeBtn = document.getElementById('cmdbdrift-batch-close');
        const previewBody = document.getElementById('cmdbdrift-batch-preview-body');
        const hiddenContainer = document.getElementById('cmdbdrift-batch-hidden-inputs');

        if (!previewBtn || !countEl || !drawer) {
            return;
        }

        if (closeBtn) {
            closeBtn.addEventListener('click', () => {
                drawer.classList.add('d-none');
            });
        }

        const getSelected = () => checkboxes.filter((cb) => cb.checked);

        const updateCount = () => {
            const selected = getSelected();
            countEl.textContent = String(selected.length);
            previewBtn.disabled = selected.length === 0;
        };

        checkboxes.forEach((cb) => cb.addEventListener('change', updateCount));

        if (selectAll) {
            selectAll.addEventListener('change', () => {
                checkboxes.forEach((cb) => {
                    cb.checked = selectAll.checked;
                });
                updateCount();
            });
        }

        previewBtn.addEventListener('click', () => {
            const selected = getSelected();
            if (!selected.length || !previewBody || !hiddenContainer) {
                return;
            }

            while (previewBody.firstChild) {
                previewBody.removeChild(previewBody.firstChild);
            }
            while (hiddenContainer.firstChild) {
                hiddenContainer.removeChild(hiddenContainer.firstChild);
            }

            selected.forEach((cb) => {
                const fp = cb.getAttribute('data-fingerprint') || '';
                const hostname = cb.getAttribute('data-hostname') || '';
                const action = cb.getAttribute('data-default-action') || '';
                const rawDiffs = cb.getAttribute('data-diffs') || '{}';

                let diffs = {};
                try {
                    diffs = JSON.parse(rawDiffs);
                } catch (_err) {
                    diffs = {};
                }

                const tr = document.createElement('tr');

                const tdHost = document.createElement('td');
                tdHost.className = 'fw-semibold';
                tdHost.textContent = hostname;

                const tdAction = document.createElement('td');
                const badge = document.createElement('span');
                badge.className = 'badge bg-blue-lt text-blue';
                badge.textContent = action;
                tdAction.appendChild(badge);

                const tdFields = document.createElement('td');
                const keys = Object.keys(diffs);
                tdFields.textContent = keys.length ? keys.join(', ') : 'status update';

                tr.appendChild(tdHost);
                tr.appendChild(tdAction);
                tr.appendChild(tdFields);
                previewBody.appendChild(tr);

                const input = document.createElement('input');
                input.type = 'hidden';
                input.name = 'batch_fingerprints[]';
                input.value = fp;
                hiddenContainer.appendChild(input);
            });

            drawer.classList.remove('d-none');
            drawer.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        });
    }

    function initDiffViewer() {
        const panel = document.getElementById('cmdbdrift-diff-panel');
        const titleEl = document.getElementById('cmdbdrift-diff-title');
        const bodyEl = document.getElementById('cmdbdrift-diff-body');
        const closeBtn = document.getElementById('cmdbdrift-diff-close');

        if (!panel || !titleEl || !bodyEl) {
            return;
        }

        if (closeBtn) {
            closeBtn.addEventListener('click', () => {
                panel.classList.add('d-none');
            });
        }

        document.querySelectorAll('[data-cmdbdrift-diff-btn="1"]').forEach((btn) => {
            btn.addEventListener('click', () => {
                const hostname = btn.getAttribute('data-hostname') || '';
                const rawDiffs = btn.getAttribute('data-diffs') || '{}';
                let diffs = {};
                try {
                    diffs = JSON.parse(rawDiffs);
                } catch (_err) {
                    diffs = {};
                }

                titleEl.textContent = hostname;
                while (bodyEl.firstChild) {
                    bodyEl.removeChild(bodyEl.firstChild);
                }

                const keys = Object.keys(diffs);
                if (!keys.length) {
                    const tr = document.createElement('tr');
                    const td = document.createElement('td');
                    td.colSpan = 3;
                    td.className = 'text-secondary';
                    td.textContent = 'No attribute differences detected.';
                    tr.appendChild(td);
                    bodyEl.appendChild(tr);
                } else {
                    keys.forEach((field) => {
                        const entry = diffs[field] || {};
                        const tr = document.createElement('tr');

                        const tdField = document.createElement('td');
                        tdField.className = 'fw-semibold';
                        tdField.textContent = field;

                        const tdCmdb = document.createElement('td');
                        tdCmdb.textContent = formatValue(entry.cmdb);

                        const tdLive = document.createElement('td');
                        tdLive.textContent = formatValue(entry.live);

                        tr.appendChild(tdField);
                        tr.appendChild(tdCmdb);
                        tr.appendChild(tdLive);
                        bodyEl.appendChild(tr);
                    });
                }

                panel.classList.remove('d-none');
                panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
            });
        });
    }

    function renderImpactGraph(container) {
        const raw = container.getAttribute('data-cmdbdrift-graph');
        if (!raw) {
            return;
        }

        let data;
        try {
            data = JSON.parse(raw);
        } catch (_err) {
            return;
        }

        const nodes = Array.isArray(data.nodes) ? data.nodes : [];
        const edges = Array.isArray(data.edges) ? data.edges : [];

        while (container.firstChild) {
            container.removeChild(container.firstChild);
        }

        if (!nodes.length) {
            const empty = document.createElement('div');
            empty.className = 'text-secondary small';
            empty.textContent = 'No dependency graph nodes available for this item.';
            container.appendChild(empty);
            return;
        }

        const layerOrder = {
            Host: 0,
            ProcessGroup: 1,
            Service: 2,
            BusinessService: 3,
            Appliance: 3,
        };

        const columns = [[], [], [], []];
        nodes.forEach((node) => {
            const idx = Object.prototype.hasOwnProperty.call(layerOrder, node.type)
                ? layerOrder[node.type]
                : 2;
            columns[idx].push(node);
        });

        const colWidth = 190;
        const nodeW = 148;
        const nodeH = 52;
        const rowGap = 72;
        const maxRows = Math.max(1, ...columns.map((c) => c.length));
        const svgWidth = Math.max(760, columns.length * colWidth);
        const svgHeight = Math.max(160, maxRows * rowGap + 40);

        const svg = document.createElementNS(SVG_NS, 'svg');
        svg.setAttribute('class', 'cmdbdrift-svg');
        svg.setAttribute('viewBox', '0 0 ' + svgWidth + ' ' + svgHeight);
        svg.setAttribute('role', 'img');
        svg.setAttribute('aria-label', 'Business Service Impact Map');

        const positions = {};
        columns.forEach((col, colIdx) => {
            col.forEach((node, rowIdx) => {
                positions[node.id] = {
                    x: 20 + colIdx * colWidth,
                    y: 24 + rowIdx * rowGap,
                };
            });
        });

        edges.forEach((edge) => {
            const from = positions[edge.source];
            const to = positions[edge.target];
            if (!from || !to) {
                return;
            }

            const x1 = from.x + nodeW;
            const y1 = from.y + nodeH / 2;
            const x2 = to.x;
            const y2 = to.y + nodeH / 2;

            const line = document.createElementNS(SVG_NS, 'line');
            line.setAttribute('class', 'cmdbdrift-edge-line');
            line.setAttribute('x1', String(x1));
            line.setAttribute('y1', String(y1));
            line.setAttribute('x2', String(x2));
            line.setAttribute('y2', String(y2));
            svg.appendChild(line);

            const label = document.createElementNS(SVG_NS, 'text');
            label.setAttribute('class', 'cmdbdrift-edge-label');
            label.setAttribute('x', String((x1 + x2) / 2));
            label.setAttribute('y', String((y1 + y2) / 2 - 4));
            label.setAttribute('text-anchor', 'middle');
            label.textContent = String(edge.relation || '');
            svg.appendChild(label);
        });

        nodes.forEach((node) => {
            const pos = positions[node.id];
            if (!pos) {
                return;
            }

            const g = document.createElementNS(SVG_NS, 'g');

            const rect = document.createElementNS(SVG_NS, 'rect');
            const typeSlug = String(node.type || 'node').toLowerCase();
            rect.setAttribute('class', 'cmdbdrift-node-rect cmdbdrift-node-rect--' + typeSlug);
            rect.setAttribute('x', String(pos.x));
            rect.setAttribute('y', String(pos.y));
            rect.setAttribute('width', String(nodeW));
            rect.setAttribute('height', String(nodeH));
            g.appendChild(rect);

            const title = document.createElementNS(SVG_NS, 'text');
            title.setAttribute('class', 'cmdbdrift-node-title');
            title.setAttribute('x', String(pos.x + 10));
            title.setAttribute('y', String(pos.y + 22));
            title.textContent = String(node.label || node.id).slice(0, 20);
            g.appendChild(title);

            const sub = document.createElementNS(SVG_NS, 'text');
            sub.setAttribute('class', 'cmdbdrift-node-sub');
            sub.setAttribute('x', String(pos.x + 10));
            sub.setAttribute('y', String(pos.y + 39));
            const subText = node.sla_tier
                ? String(node.type) + ' · ' + String(node.sla_tier).toUpperCase()
                : String(node.type || '');
            sub.textContent = subText;
            g.appendChild(sub);

            svg.appendChild(g);
        });

        container.appendChild(svg);
    }

    function initImpactGraphs() {
        document.querySelectorAll('[data-cmdbdrift-graph]').forEach(renderImpactGraph);
    }

    document.addEventListener('DOMContentLoaded', () => {
        initFilters();
        initHealthGauges();
        initBatchDrawer();
        initDiffViewer();
        initImpactGraphs();
    });
})();
