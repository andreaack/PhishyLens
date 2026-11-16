'use strict';
// PhishyLens: Intelligence & Relationships panel (correlation, IOC graph, IOC detail, pivots, investigation).
// Data comes from result.intel (server-built, additive) and /api/intel/* + /api/investigation/*.
// Every dynamic value is written with textContent / setAttribute: nothing from analyzed artifacts or providers is
// ever interpolated into HTML here.

const _preIntelRenderResult = renderResult;
const intelState = { r: null, selected: null, focus: null, steps: [], busy: false, inv: null, lastSummary: null };
try { intelState.inv = localStorage.getItem('pl_inv') || null; } catch { /* storage may be blocked */ }

const INTEL_TYPE_COL = { artifact: 0, url: 1, email: 1, domain: 2, ipv4: 3, ipv6: 3, hash: 4, malware: 4, vulnerability: 4, technique: 4 };
const INTEL_TYPE_LABEL = { artifact: 'Artifact', url: 'URL', email: 'Email', domain: 'Domain', ipv4: 'IPv4', ipv6: 'IPv6', hash: 'Hash',
  malware: 'Malware', vulnerability: 'Vulnerability', technique: 'ATT&CK' };
const INTEL_CLS = {
  'likely malicious': { glyph: '✖', cls: 'bad', label: 'Likely malicious' },
  'disputed': { glyph: '▲', cls: 'warn', label: 'Disputed' },
  'suspicious (single source)': { glyph: '▲', cls: 'warn', label: 'Suspicious (single source)' },
  'no malicious indicators': { glyph: '✔', cls: 'ok', label: 'No malicious indicators' },
  'unknown': { glyph: '•', cls: 'na', label: 'Unknown' },
};
const SVG_NS = 'http://www.w3.org/2000/svg';

function ie(tag, cls, text, attrs) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  for (const k in (attrs || {})) n.setAttribute(k, attrs[k]);
  return n;
}
function ibtn(label, onclick, cls = 'btn-mini', disabled = false) {
  const b = ie('button', cls, label, { type: 'button' });
  b.addEventListener('click', onclick);
  b.disabled = !!disabled;
  return b;
}
async function ipost(url, body) {
  const resp = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.error || ('HTTP ' + resp.status));
  return data;
}

renderResult = function (r) {
  _preIntelRenderResult(r);
  const el = document.getElementById('js-results');
  if (!r || !r.intel || !r.intel.graph || !el) return;
  const nodes = r.intel.graph.nodes || [];
  if (nodes.length < 2) return;                          // nothing relational to show
  intelState.r = r; intelState.selected = null; intelState.focus = null; intelState.steps = []; gs.hiddenTypes = new Set(); gs.relOff = new Set();
  const anchor = document.getElementById('js-visual-map') || el.querySelector('.insights-kc') || el.querySelector('.overview-card');
  const fired = (r.intel.correlation || []).length;
  const html = sec('Intelligence and relationships', '<div class="intel" id="intel-root"></div>', fired ? `${fired} correlation${fired > 1 ? 's' : ''}` : `${nodes.length} observables`, true)
    .replace('<div class="section-card ', '<div id="js-intel" class="section-card ');
  if (anchor) anchor.insertAdjacentHTML('afterend', html); else el.insertAdjacentHTML('beforeend', html);
  buildIntelPanel();
};

function buildIntelPanel() {
  const root = document.getElementById('intel-root');
  if (!root) return;
  root.replaceChildren(
    ie('div', 'intel-summary', null, { id: 'intel-summary' }),
    ie('div', 'intel-toolbar', null, { id: 'intel-toolbar' }),
    (() => {
      const lay = ie('div', 'intel-layout');
      const wrap = ie('div', 'intel-graph-wrap');
      const svg = document.createElementNS(SVG_NS, 'svg');
      svg.setAttribute('id', 'intel-svg'); svg.setAttribute('role', 'group'); svg.setAttribute('tabindex', '0');
      svg.setAttribute('aria-label', 'Relationship graph. Plus and minus zoom, zero fits, arrow keys pan. Tab to a node, Enter selects, E expands, F focuses.');
      wrap.append(svg, ie('div', 'intel-hidden', null, { id: 'intel-hidden' }));
      lay.append(wrap, ie('aside', 'intel-detail', 'Select an observable to see its intelligence, relationships and pivot options.', { id: 'intel-detail', 'aria-live': 'polite' }));
      return lay;
    })(),
    ie('div', 'intel-pivot', null, { id: 'intel-pivot' }),
    ie('div', 'intel-inv', null, { id: 'intel-inv' }));
  renderIntelSummary();
  renderInvestigation();
  bindGraphInteraction();
  initGraph();
}

// ─── correlation + assessment (explainable) ───────────────────────
const ROLE_LABEL = { required: 'Established', supporting: 'Contributed', booster: 'Raised confidence', corroboration: 'External corroboration', contradiction: 'Contradicting' };
function renderIntelSummary() {
  const box = document.getElementById('intel-summary');
  const intel = intelState.r.intel;
  box.replaceChildren();
  const corr = intel.correlation || [];
  if (!corr.length) box.append(ie('p', 'intel-muted', 'No correlation rule fired: the individual findings did not combine into a larger pattern.'));
  corr.forEach(c => {
    const d = ie('details', 'intel-rule');
    const sm = ie('summary');
    sm.append(ie('span', 'intel-conf conf-' + c.confidence, c.confidence.charAt(0).toUpperCase() + c.confidence.slice(1) + ' confidence'), ie('strong', null, ' ' + c.title));
    d.append(sm, ie('p', 'intel-muted', c.explanation));
    const ul = ie('ul', 'intel-contrib');
    (c.contributions || []).forEach(x => {
      const li = ie('li', 'contrib-' + x.role);
      li.append(ie('span', 'contrib-role', ROLE_LABEL[x.role] || x.role), document.createTextNode(' ' + x.text));
      ul.append(li);
    });
    d.append(ul);
    box.append(d);
  });
  const a = intel.assessment;
  if (a && (a.adjustments || []).length && a.adjusted_score === a.base_score) {
    box.append(ie('p', 'intel-muted', `Intelligence corroboration: no net change to the ${a.base_score}% primary score.`));
  } else if (a && (a.adjustments || []).length) {
    const p = ie('div', 'intel-assess');
    p.append(ie('strong', null, `Intelligence corroboration: would move ${a.base_score}% → ${a.adjusted_score}%`),
      ie('span', 'intel-muted', `  Informational only. The primary analysis score and verdict above stay ${a.base_score}% / ${a.verdict_base}.`));
    const ul = ie('ul', 'intel-contrib');
    a.adjustments.forEach(x => ul.append(ie('li', null, `${x.points > 0 ? '+' : ''}${x.points}  ${x.label}: ${x.why}`)));
    p.append(ul);
    box.append(p);
  }
}

// ─── graph view (client-side: focus / expand / collapse / filters / zoom / pan) ──
// The full graph (≤150 observables, built server-side) lives in intel.graph; IntelGraph (intel_graph.js) holds the pure logic.
const NODE_W = 172, NODE_H = 26, NODE_GAP = 8, COL_W = 202, OVERVIEW_MAX = 24;
const gs = { ix: null, vis: new Set(), mode: 'overview', hiddenTypes: new Set(), relOff: new Set(), t: { k: 1, x: 0, y: 0 }, layout: null, note: '' };

function nodeRank(n) {
  const v = (intelState.r.intel.verdicts || {})[n.id];
  const c = v ? v.classification : '';
  return c === 'likely malicious' ? 3 : (c === 'disputed' || c === 'suspicious (single source)') ? 2 : n.type === 'malware' ? 2 : 0;
}
const relOk = rel => !gs.relOff.has(rel);

function initGraph(extraVisible) {
  const G = window.IntelGraph;
  gs.ix = G.index(intelState.r.intel.graph);
  gs.vis = G.initialVisible(gs.ix, nodeRank, OVERVIEW_MAX);
  (extraVisible || []).forEach(id => { if (gs.ix.nodes.has(id)) gs.vis.add(id); });
  if (intelState.focus && !gs.ix.nodes.has(intelState.focus)) intelState.focus = null;
  gs.mode = intelState.focus ? 'focus' : 'overview';
  gs.note = '';
  drawGraph(true);
}
function refreshIntelView() { drawGraph(false); }

function drawGraph(refit) {
  const G = window.IntelGraph, svg = document.getElementById('intel-svg');
  if (!svg || !gs.ix) return;
  const focus = gs.mode === 'focus' ? intelState.focus : null;
  const ids = [...gs.vis].filter(id => gs.ix.nodes.has(id) && (!gs.hiddenTypes.has(gs.ix.nodes.get(id).type) || id === focus || id === intelState.selected));
  const lay = focus ? G.layoutFocus(ids, gs.ix, focus, NODE_W, NODE_H, NODE_GAP, COL_W) : G.layoutColumns(ids, gs.ix, NODE_W, NODE_H, NODE_GAP, COL_W);
  gs.layout = lay;
  svg.replaceChildren();
  const vp = document.createElementNS(SVG_NS, 'g'); vp.setAttribute('id', 'intel-vp');
  const edgeEls = [], idset = new Set(ids);
  const rels = new Set();
  gs.ix.nodes.forEach((_n, id) => (gs.ix.out.get(id) || []).forEach(e => rels.add(e.rel)));
  (gs.ix.out.get(ids[0]) || []);
  ids.forEach(id => (gs.ix.out.get(id) || []).forEach(e => {
    if (!idset.has(e.dst) || !relOk(e.rel)) return;
    const a = lay.pos[e.src], b = lay.pos[e.dst]; if (!a || !b) return;
    const fwd = b.x > a.x, x1 = fwd ? a.x + NODE_W : a.x, x2 = fwd ? b.x : b.x + NODE_W, y1 = a.y + NODE_H / 2, y2 = b.y + NODE_H / 2;
    const dx = Math.max(30, Math.abs(x2 - x1) / 2) * (fwd ? 1 : -1);
    const p = document.createElementNS(SVG_NS, 'path');
    p.setAttribute('d', `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`);
    p.setAttribute('class', 'iedge'); p.dataset.src = e.src; p.dataset.dst = e.dst;
    const t = document.createElementNS(SVG_NS, 'title'); t.textContent = `${e.rel} (source: ${e.source || 'phishylens'})`;
    p.append(t); vp.append(p); edgeEls.push(p);
  }));
  ids.forEach(id => {
    const n = gs.ix.nodes.get(id), v = (intelState.r.intel.verdicts || {})[id];
    const c = v ? (INTEL_CLS[v.classification] || null) : null;
    const hidden = (gs.ix.out.get(id) || []).concat(gs.ix.in.get(id) || []).filter(e => !idset.has(e.src === id ? e.dst : e.src)).length;
    const grp = document.createElementNS(SVG_NS, 'g');
    grp.setAttribute('class', 'inode' + (c ? ' icls-' + c.cls : '') + (id === intelState.selected ? ' selected' : '') + (id === focus ? ' focus' : ''));
    grp.setAttribute('transform', `translate(${lay.pos[id].x},${lay.pos[id].y})`);
    grp.setAttribute('tabindex', '0'); grp.setAttribute('role', 'button');
    grp.setAttribute('aria-label', `${INTEL_TYPE_LABEL[n.type] || n.type} ${n.value}${c ? ', ' + c.label : ''}${hidden ? `, ${hidden} more relationships` : ''}`);
    const rect = document.createElementNS(SVG_NS, 'rect'); rect.setAttribute('width', NODE_W); rect.setAttribute('height', NODE_H); rect.setAttribute('rx', 5);
    const glyph = document.createElementNS(SVG_NS, 'text'); glyph.setAttribute('x', 9); glyph.setAttribute('y', 18); glyph.setAttribute('class', 'iglyph');
    glyph.textContent = c ? c.glyph : (INTEL_TYPE_LABEL[n.type] || n.type).charAt(0);
    const label = document.createElementNS(SVG_NS, 'text'); label.setAttribute('x', 24); label.setAttribute('y', 18);
    const full = n.type === 'url' ? n.value.split('://').pop() : n.value;
    label.textContent = full.length > 18 ? full.slice(0, 17) + '…' : full;
    const title = document.createElementNS(SVG_NS, 'title'); title.textContent = `${INTEL_TYPE_LABEL[n.type] || n.type}: ${n.value}`;
    grp.append(rect, glyph, label, title);
    if (hidden) {                                              // "+N" badge: this node has relationships that are not shown
      const badge = document.createElementNS(SVG_NS, 'text'); badge.setAttribute('x', NODE_W - 6); badge.setAttribute('y', 18); badge.setAttribute('text-anchor', 'end'); badge.setAttribute('class', 'ibadge');
      badge.textContent = '+' + hidden; grp.append(badge);
    }
    grp.addEventListener('click', ev => { ev.stopPropagation(); selectIntelNode(id); });
    grp.addEventListener('dblclick', ev => { ev.stopPropagation(); expandNode(id); });
    grp.addEventListener('keydown', ev => {
      if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); selectIntelNode(id); }
      else if (ev.key === 'e') expandNode(id); else if (ev.key === 'f') focusNode(id);
    });
    grp.addEventListener('mouseenter', () => edgeEls.forEach(p => p.classList.toggle('hot', p.dataset.src === id || p.dataset.dst === id)));
    grp.addEventListener('mouseleave', () => edgeEls.forEach(p => p.classList.remove('hot')));
    vp.append(grp);
  });
  svg.append(vp);
  if (refit) fitGraph(); else applyTransform();
  renderIntelToolbar(rels, ids.length);
}

function applyTransform() {
  const vp = document.getElementById('intel-vp'); if (!vp) return;
  vp.setAttribute('transform', `translate(${gs.t.x},${gs.t.y}) scale(${gs.t.k})`);
}
function svgSize() { const s = document.getElementById('intel-svg'); const r = s.getBoundingClientRect(); return { w: r.width || 600, h: r.height || 360 }; }
function fitGraph() {
  const svg = document.getElementById('intel-svg'), { w } = svgSize(), L = gs.layout, G = window.IntelGraph;
  const k = G.fit(L.width, L.height, w, 100000, 12).k;                      // width decides the scale; height follows the content
  const h = Math.max(220, Math.min(520, Math.round(L.height * k + 28)));
  svg.style.height = h + 'px';
  gs.t = G.fit(L.width, L.height, w, h, 12); applyTransform();
}
function zoomBy(f, cx, cy) { const { w, h } = svgSize(); gs.t = window.IntelGraph.zoomAt(gs.t, f, cx == null ? w / 2 : cx, cy == null ? h / 2 : cy); applyTransform(); }

function expandNode(id) {
  const r = window.IntelGraph.expand(gs.vis, gs.ix, id, relOk, gs.hiddenTypes, 25);
  gs.vis = r.vis;
  gs.note = r.added ? `Expanded ${INTEL_TYPE_LABEL[gs.ix.nodes.get(id).type] || ''} node: +${r.added} observable${r.added > 1 ? 's' : ''}${r.truncated ? `, ${r.truncated} more not shown (expand again after filtering)` : ''}.` : 'Nothing more to expand with the current filters.';
  drawGraph(false);
}
function collapseNode(id) {
  const r = window.IntelGraph.collapse(gs.vis, gs.ix, id, intelState.focus ? [intelState.focus] : []);
  gs.vis = r.vis; gs.note = r.hidden ? `Collapsed: ${r.hidden} observable${r.hidden > 1 ? 's' : ''} hidden (only reachable through this node).` : 'Nothing to collapse here.';
  drawGraph(false);
}
function focusNode(id) {
  intelState.focus = id; gs.mode = 'focus';
  gs.vis = window.IntelGraph.expand(gs.vis, gs.ix, id, relOk, gs.hiddenTypes, 40).vis;
  gs.note = 'Focus: incoming relationships on the left, outgoing on the right.';
  drawGraph(true);
}
function overviewGraph() { intelState.focus = null; gs.mode = 'overview'; gs.hiddenTypes = new Set(); gs.relOff = new Set(); initGraph(); }

function renderIntelToolbar(rels, shown) {
  const bar = document.getElementById('intel-toolbar');
  bar.replaceChildren();
  const row1 = ie('div', 'intel-tb-row');
  row1.append(ibtn(gs.mode === 'focus' ? '◎ Overview' : '◎ Overview', overviewGraph, 'intel-chip' + (gs.mode === 'overview' ? ' on' : '')),
    ibtn('Fit', () => fitGraph(), 'intel-chip'), ibtn('+', () => zoomBy(1.25), 'intel-chip intel-zoom', false), ibtn('−', () => zoomBy(0.8), 'intel-chip intel-zoom', false));
  row1.lastChild.setAttribute('aria-label', 'Zoom out'); row1.lastChild.previousSibling.setAttribute('aria-label', 'Zoom in');
  row1.append(ie('span', 'intel-muted', `Showing ${shown} of ${gs.ix.nodes.size} observables · drag to pan · scroll to zoom · double-click a node to expand`));
  bar.append(row1);
  const types = [...new Set([...gs.ix.nodes.values()].map(n => n.type))].filter(t => t !== 'artifact');
  const row2 = ie('div', 'intel-tb-row');
  row2.append(ie('span', 'intel-label', 'Types'));
  types.forEach(t => {
    const b = ibtn(INTEL_TYPE_LABEL[t] || t, () => { gs.hiddenTypes.has(t) ? gs.hiddenTypes.delete(t) : gs.hiddenTypes.add(t); drawGraph(false); }, 'intel-chip');
    b.setAttribute('aria-pressed', gs.hiddenTypes.has(t) ? 'false' : 'true'); row2.append(b);
  });
  bar.append(row2);
  const row3 = ie('div', 'intel-tb-row');
  row3.append(ie('span', 'intel-label', 'Relationships'));
  [...rels].sort().forEach(rel => {
    const b = ibtn(rel, () => { gs.relOff.has(rel) ? gs.relOff.delete(rel) : gs.relOff.add(rel); drawGraph(false); }, 'intel-chip');
    b.setAttribute('aria-pressed', gs.relOff.has(rel) ? 'false' : 'true'); row3.append(b);
  });
  bar.append(row3);
  const hid = document.getElementById('intel-hidden');
  const trunc = intelState.r.intel.graph_truncated ? ' The server keeps at most 150 observables per graph; the rest are in the IOC list.' : '';
  if (hid) hid.textContent = (gs.note || (gs.ix.nodes.size > shown ? `${gs.ix.nodes.size - shown} more observables are not shown. Select a node and use Expand or Focus to explore around it.` : '')) + trunc;
}

function bindGraphInteraction() {
  const svg = document.getElementById('intel-svg'); if (!svg || svg.dataset.bound) return;
  svg.dataset.bound = '1';
  let drag = null;
  svg.addEventListener('pointerdown', ev => { if (ev.target.closest('.inode')) return; drag = { x: ev.clientX, y: ev.clientY }; svg.setPointerCapture(ev.pointerId); svg.classList.add('panning'); });
  svg.addEventListener('pointermove', ev => { if (!drag) return; gs.t = window.IntelGraph.pan(gs.t, ev.clientX - drag.x, ev.clientY - drag.y); drag = { x: ev.clientX, y: ev.clientY }; applyTransform(); });
  const end = () => { drag = null; svg.classList.remove('panning'); };
  svg.addEventListener('pointerup', end); svg.addEventListener('pointercancel', end);
  svg.addEventListener('wheel', ev => {
    ev.preventDefault();
    const r = svg.getBoundingClientRect(); zoomBy(ev.deltaY < 0 ? 1.12 : 0.89, ev.clientX - r.left, ev.clientY - r.top);
  }, { passive: false });
  svg.addEventListener('keydown', ev => {
    if (ev.target !== svg) return;
    const step = 40;
    if (ev.key === '+' || ev.key === '=') zoomBy(1.25); else if (ev.key === '-') zoomBy(0.8); else if (ev.key === '0') fitGraph();
    else if (ev.key === 'ArrowLeft') { gs.t = window.IntelGraph.pan(gs.t, step, 0); applyTransform(); } else if (ev.key === 'ArrowRight') { gs.t = window.IntelGraph.pan(gs.t, -step, 0); applyTransform(); }
    else if (ev.key === 'ArrowUp') { gs.t = window.IntelGraph.pan(gs.t, 0, step); applyTransform(); } else if (ev.key === 'ArrowDown') { gs.t = window.IntelGraph.pan(gs.t, 0, -step); applyTransform(); }
    else return;
    ev.preventDefault();
  });
  if (window.ResizeObserver) new ResizeObserver(() => { if (gs.layout && !gs.userMoved) fitGraph(); }).observe(svg);
}

// ─── observable detail ────────────────────────────────────────────
async function selectIntelNode(id) {
  intelState.selected = id;
  document.querySelectorAll('#intel-svg .inode').forEach(n => n.classList.remove('selected'));
  const box = document.getElementById('intel-detail');
  box.textContent = 'Loading…';
  try {
    const d = await ipost('/api/intel/observable', { intel: intelState.r.intel, id });
    renderIntelDetail(d);
    drawGraph(false);
  } catch (e) { box.textContent = 'Could not load details: ' + e.message; }
}

function stanceRow(a, kind) {
  const li = ie('li', 'src-' + kind);
  li.append(ie('strong', null, a.source), document.createTextNode(` ${a.summary || kind}`));
  const meta = [a.confidence && (a.confidence + ' confidence'), a.observed_at && ('retrieved ' + a.observed_at.slice(0, 10))].filter(Boolean).join(' · ');
  if (meta) li.append(ie('span', 'intel-muted', '  ' + meta));
  return li;
}

function renderIntelDetail(d) {
  const box = document.getElementById('intel-detail');
  const o = d.observable, v = d.verdict;
  const assessable = ['url', 'domain', 'ipv4', 'ipv6', 'hash', 'email'].includes(o.type);
  const c = !assessable ? { glyph: '–', cls: 'na', label: 'Not assessed' } : v ? (INTEL_CLS[v.classification] || INTEL_CLS.unknown) : INTEL_CLS.unknown;
  box.replaceChildren();
  const head = ie('div', 'idet-head');
  head.append(ie('span', 'idet-type', INTEL_TYPE_LABEL[o.type] || o.type), ie('span', 'idet-cls cls-' + c.cls, `${c.glyph} ${c.label}`));
  box.append(head, ie('div', 'idet-value', o.value));
  if (v) box.append(ie('p', 'intel-muted', v.explanation));
  else if (assessable) box.append(ie('p', 'intel-muted', 'No intelligence source has answered for this observable yet. Use Enrich to query configured providers.'));
  else box.append(ie('p', 'intel-muted', o.type === 'artifact' ? 'The analyzed artifact itself. Its verdict is in the summary above.' : 'Context object: not a reputation target.'));

  if (v) {
    const grp = (title, arr, kind) => {
      if (!arr.length) return;
      box.append(ie('h5', 'idet-h', `${title} (${arr.length})`));
      const ul = ie('ul', 'idet-list'); arr.forEach(a => ul.append(stanceRow(a, kind))); box.append(ul);
    };
    grp('Supporting', v.supporting, 'sup'); grp('Contradicting', v.contradicting, 'con'); grp('Unavailable', v.unavailable, 'una'); grp('Context', v.context || [], 'ctx');
    const h = v.history || {};
    box.append(ie('h5', 'idet-h', 'History'));
    const dl = ie('dl', 'idet-dl');
    [['First seen', h.first_seen || 'not provided by any source'], ['Last seen', h.last_seen || 'not provided by any source'],
     ['Observations', h.observation_count], ['Sources', h.source_count], ['Related cases', h.related_case_count]].forEach(([k, val]) => { dl.append(ie('dt', null, k), ie('dd', null, String(val ?? 0))); });
    box.append(dl);
  }
  if ((d.relationships || []).length) {
    box.append(ie('h5', 'idet-h', `Relationships (${d.relationships.length})`));
    const ul = ie('ul', 'idet-list');
    d.relationships.slice(0, 12).forEach(rl => {
      const li = ie('li');
      const b = ie('button', 'idet-link', rl.other.value, { type: 'button' });
      b.addEventListener("click", () => selectIntelNode(rl.other.id));
      li.append(ie('span', 'intel-muted', rl.direction === 'out' ? `${rl.rel} → ` : `← ${rl.rel} `), b, ie('span', 'intel-muted', `  via ${rl.source || 'phishylens'}`));
      ul.append(li);
    });
    box.append(ul);
  }
  const atk = (intelState.r.mitre && intelState.r.mitre.techniques || []).filter(t => (t.evidence_findings || []).length).slice(0, 5);
  if (atk.length && ['artifact', 'url', 'domain'].includes(o.type)) {
    box.append(ie('h5', 'idet-h', 'ATT&CK (from this analysis)'));
    const ul = ie('ul', 'idet-list'); atk.forEach(t => ul.append(ie('li', null, `${t.id} ${t.name}`))); box.append(ul);
  }
  const related = (d.related_cases || []);
  if (related.length) {
    box.append(ie('h5', 'idet-h', `Seen in ${related.length} other case${related.length > 1 ? 's' : ''}`), ie('div', 'idet-cases', related.join(', ')));
  }
  const act = ie('div', 'idet-actions');
  const can = (d.pivot_actions || []).length > 0;
  act.append(
    ibtn('Enrich', () => runPivot(o.id, 0), 'btn-mini', !can || intelState.busy),
    ibtn('Pivot', () => runPivot(o.id, 1), 'btn-mini', !can || intelState.busy),
    ibtn('Focus', () => focusNode(o.id), 'btn-mini'),
    ibtn('Expand', () => expandNode(o.id), 'btn-mini'),
    ibtn('Collapse', () => collapseNode(o.id), 'btn-mini'),
    ibtn('Add to investigation', () => addToInvestigation(), 'btn-mini'),
    ibtn('Related cases', () => searchRelated(o.value), 'btn-mini'),
    ibtn('Export STIX', () => exportStix(), 'btn-mini', !intelState.inv));
  box.append(act);
}

// ─── enrich / pivot (async job + visible status) ──────────────────
async function runPivot(id, depth) {
  if (intelState.busy) return;
  intelState.busy = true; intelState.steps = [];
  renderPivotStatus('running');
  try {
    const start = await ipost('/api/intel/pivot', { intel: intelState.r.intel, seeds: [id], limits: { max_depth: depth }, case: intelState.r.case_number || '' });
    const t0 = Date.now();
    for (;;) {
      await new Promise(res => setTimeout(res, 600));
      const resp = await fetch('/api/intel/pivot/' + encodeURIComponent(start.job));
      const j = await resp.json();
      intelState.steps = j.steps || [];
      if (j.status === 'running' && Date.now() - t0 < 70000) { renderPivotStatus('running'); continue; }
      if (j.status !== 'done') { renderPivotStatus('failed', j.error || 'timed out waiting for providers'); break; }
      const out = j.result;
      intelState.r.intel.graph = out.graph; intelState.r.intel.assertions = out.assertions; intelState.r.intel.verdicts = out.verdicts;
      intelState.lastSummary = out.summary;
      renderPivotStatus('done', null, out.summary);
      initGraph((out.new_nodes || []).slice(0, 40));
      selectIntelNode(id);
      break;
    }
  } catch (e) { renderPivotStatus('failed', e.message); }
  intelState.busy = false;
}

function renderPivotStatus(state, err, summary) {
  const box = document.getElementById('intel-pivot');
  if (!box) return;
  box.replaceChildren();
  const steps = intelState.steps;
  const n = k => steps.filter(s => s.status === k).length;
  const row = ie('div', 'pivot-chips');
  row.append(ie('span', 'pchip run', state === 'running' ? '⟳ working…' : state === 'done' ? '● done' : '✖ failed'),
    ie('span', 'pchip ok', `✔ ${n('completed')} completed`), ie('span', 'pchip bad', `✖ ${n('failed')} failed`), ie('span', 'pchip na', `– ${n('skipped')} skipped`));
  box.append(row);
  if (err) box.append(ie('p', 'intel-muted', 'Pivot error: ' + err));
  if (summary) {
    box.append(ie('p', 'intel-muted', `${summary.requests_used}/${summary.max_requests} requests used, depth limit ${summary.depth_limit}.`));
    (summary.stopped_because || []).forEach(m => box.append(ie('p', 'intel-stop', 'Pivot note: ' + m)));
  }
  if (steps.length) {
    const d = ie('details', 'pivot-steps');
    d.append(ie('summary', null, `Enrichment activity (${steps.length})`));
    const ul = ie('ul', 'idet-list');
    steps.slice(0, 60).forEach(s => ul.append(ie('li', 'pstep-' + s.status, `${s.display || s.provider} · ${s.type} ${s.value} → ${s.status}${s.reason ? ' (' + s.reason + ')' : ''}${s.cached ? ' [cached]' : ''}`)));
    if (steps.length > 60) ul.append(ie('li', 'intel-muted', `+${steps.length - 60} more (mostly skipped: see the notes above for why)`));
    d.append(ul); box.append(d);
  }
}

// ─── investigation ────────────────────────────────────────────────
function slimResult() {
  const r = intelState.r;
  return { case_number: r.case_number, mode: r.mode, input: String(r.input || '').slice(0, 300), verdict: r.verdict, score: r.score,
    findings: (r.findings || []).slice(0, 100).map(f => ({ name: f.name, severity: f.severity })),
    exec_summary: { headline: (r.exec_summary && r.exec_summary.headline) || '' } };
}
async function addToInvestigation() {
  try {
    const body = { intel: intelState.r.intel, result: slimResult() };
    if (!intelState.inv) {
      const d = await ipost('/api/investigation', { ...body, title: String(intelState.r.input || 'Investigation').slice(0, 120) });
      intelState.inv = d.id; try { localStorage.setItem('pl_inv', d.id); } catch { /* ignore */ }
      toast('Investigation ' + d.id + ' created');
    } else {
      await ipost('/api/investigation/' + encodeURIComponent(intelState.inv) + '/add', { ...body, pivot_summary: intelState.lastSummary || undefined });
      toast('Added to ' + intelState.inv);
    }
    renderInvestigation();
  } catch (e) { toast('Investigation: ' + e.message); }
}
async function exportStix() {
  if (!intelState.inv) return;
  try {
    const resp = await fetch('/api/investigation/' + encodeURIComponent(intelState.inv) + '/stix');
    if (!resp.ok) { const e = await resp.json().catch(() => ({})); throw new Error(e.error || ('HTTP ' + resp.status)); }
    const blob = await resp.blob();
    const a = ie('a', null, null, { href: URL.createObjectURL(blob), download: intelState.inv + '.stix.json' });
    document.body.append(a); a.click(); a.remove();
  } catch (e) { toast('STIX export: ' + e.message); }
}
async function searchRelated(value) {
  const box = document.getElementById('intel-detail');
  try {
    const resp = await fetch('/api/cases/search?ioc=' + encodeURIComponent(value));
    const d = await resp.json();
    const ul = ie('ul', 'idet-list');
    (d.cases || []).forEach(c => ul.append(ie('li', null, `${c.case_number} · ${c.type} · ${c.verdict} · ${c.score}%`)));
    box.append(ie('h5', 'idet-h', `Cases containing this IOC (${(d.cases || []).length})`), (d.cases || []).length ? ul : ie('p', 'intel-muted', 'No other saved case contains it.'));
  } catch (e) { toast('Search failed: ' + e.message); }
}
async function renderInvestigation() {
  const box = document.getElementById('intel-inv');
  if (!box) return;
  box.replaceChildren();
  if (!intelState.inv) {
    box.append(ie('span', 'intel-muted', 'Not part of an investigation. '), ibtn('Start investigation from this analysis', addToInvestigation, 'btn-mini'));
    return;
  }
  let inv = null;
  try { const resp = await fetch('/api/investigation/' + encodeURIComponent(intelState.inv)); if (resp.ok) inv = await resp.json(); } catch { /* offline */ }
  if (!inv) {
    intelState.inv = null; try { localStorage.removeItem('pl_inv'); } catch { /* ignore */ }
    box.append(ie('span', 'intel-muted', 'The saved investigation is no longer available. '), ibtn('Start a new one', addToInvestigation, 'btn-mini'));
    return;
  }
  box.append(ie('strong', null, inv.id), ie('span', 'intel-muted', `  ${inv.graph.nodes.length} observables · ${(inv.cases || []).length} case(s) · ${(inv.notes || []).length} note(s)`));
  const sys = inv.system_verdict || {};
  const row = ie('div', 'inv-row');
  row.append(ie('span', 'intel-muted', `PhishyLens: ${sys.verdict || 'n/a'} (${sys.score ?? 'n/a'}%)`));
  const sel = ie('select', 'inv-select', null, { 'aria-label': 'Analyst verdict' });
  ['undetermined', 'malicious', 'suspicious', 'benign'].forEach(v => { const o = ie('option', null, v, { value: v }); if (inv.analyst_verdict && inv.analyst_verdict.verdict === v) o.selected = true; sel.append(o); });
  row.append(ie('span', 'intel-label', 'Analyst verdict'), sel, ibtn('Save', async () => {
    try { await ipost('/api/investigation/' + encodeURIComponent(inv.id) + '/verdict', { verdict: sel.value }); toast('Verdict saved'); } catch (e) { toast(e.message); }
  }));
  box.append(row);
  const nrow = ie('div', 'inv-row');
  const ta = ie('input', 'tool-input', null, { type: 'text', placeholder: 'Add a note…', maxlength: 500, 'aria-label': 'Investigation note' });
  nrow.append(ta, ibtn('Add note', async () => {
    if (!ta.value.trim()) return;
    try { await ipost('/api/investigation/' + encodeURIComponent(inv.id) + '/notes', { text: ta.value }); renderInvestigation(); } catch (e) { toast(e.message); }
  }), ibtn('Add this analysis', addToInvestigation), ibtn('Export STIX 2.1', exportStix));
  box.append(nrow);
  if ((inv.notes || []).length) {
    const ul = ie('ul', 'idet-list');
    inv.notes.slice(-5).forEach(n => ul.append(ie('li', null, `${n.at.slice(0, 16).replace('T', ' ')}  ${n.text}`)));
    box.append(ul);
  }
}

// ─── small-viewport drawer for the right-hand utilities panel ─────
(function () {
  const btn = document.getElementById('js-rp-toggle');
  if (!btn) return;
  const set = open => { document.body.classList.toggle('rp-open', open); btn.setAttribute('aria-expanded', open ? 'true' : 'false'); };
  btn.addEventListener('click', ev => { ev.stopPropagation(); set(!document.body.classList.contains('rp-open')); });
  document.addEventListener('keydown', ev => { if (ev.key === 'Escape') set(false); });
  document.addEventListener('click', ev => { if (document.body.classList.contains('rp-open') && !ev.target.closest('#js-right-panel')) set(false); });
})();
