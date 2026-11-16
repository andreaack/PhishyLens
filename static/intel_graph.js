'use strict';
// PhishyLens: pure graph helpers for the investigation graph (visibility, expand/collapse, focus layout, zoom/pan math).
// No DOM access here so it can be unit-tested under Node (tests/test_intel_graph_js.py). Browser: window.IntelGraph.
(function (root) {
  const TYPE_COL = { artifact: 0, url: 1, email: 1, domain: 2, ipv4: 3, ipv6: 3, hash: 4, malware: 4, vulnerability: 4, technique: 4 };

  function index(graph) {
    const nodes = new Map(), out = new Map(), inn = new Map();
    (graph.nodes || []).forEach(n => { nodes.set(n.id, n); out.set(n.id, []); inn.set(n.id, []); });
    (graph.edges || []).forEach(e => {
      if (!nodes.has(e.src) || !nodes.has(e.dst) || e.src === e.dst) return;
      out.get(e.src).push(e); inn.get(e.dst).push(e);
    });
    return { nodes, out, in: inn };
  }

  function degree(ix, id) { return (ix.out.get(id) || []).length + (ix.in.get(id) || []).length; }

  // Neighbours of id honouring an optional relation filter (Set) and type filter (Set of hidden types).
  function neighbours(ix, id, relOk, typeHidden) {
    const res = [];
    (ix.out.get(id) || []).forEach(e => res.push({ edge: e, other: e.dst, dir: 'out' }));
    (ix.in.get(id) || []).forEach(e => res.push({ edge: e, other: e.src, dir: 'in' }));
    return res.filter(x => (!relOk || relOk(x.edge.rel)) && (!typeHidden || !typeHidden.has(ix.nodes.get(x.other).type)));
  }

  // Default overview: roots (artifact nodes) + the highest-priority nodes, at most `max`.
  function initialVisible(ix, rank, max) {
    const vis = new Set();
    const roots = [...ix.nodes.values()].filter(n => n.type === 'artifact').map(n => n.id);
    roots.forEach(r => vis.add(r));
    const rest = [...ix.nodes.values()].filter(n => !vis.has(n.id) && n.type !== 'technique')
      .sort((a, b) => (rank(b) - rank(a)) || (degree(ix, b.id) - degree(ix, a.id)) || a.id.localeCompare(b.id));
    for (const n of rest) { if (vis.size >= max) break; vis.add(n.id); }
    return vis;
  }

  // Reveal the neighbours of id (bounded so one click can never flood the canvas).
  function expand(vis, ix, id, relOk, typeHidden, cap) {
    const next = new Set(vis); let added = 0;
    for (const x of neighbours(ix, id, relOk, typeHidden)) {
      if (!next.has(x.other)) { if (added >= (cap || 25)) break; next.add(x.other); added++; }
    }
    return { vis: next, added, truncated: neighbours(ix, id, relOk, typeHidden).filter(x => !next.has(x.other)).length };
  }

  // Hide branches reachable ONLY through id: keep everything still connected to a root (artifact or `keep`) without passing id.
  function collapse(vis, ix, id, keep) {
    const roots = new Set([...(keep || [])].filter(k => vis.has(k) && k !== id));
    vis.forEach(v => { const n = ix.nodes.get(v); if (n && n.type === 'artifact' && v !== id) roots.add(v); });
    const reached = new Set(roots), queue = [...roots];
    while (queue.length) {
      const cur = queue.shift();
      for (const x of neighbours(ix, cur)) {
        if (x.other === id || !vis.has(x.other) || reached.has(x.other)) continue;
        reached.add(x.other); queue.push(x.other);
      }
    }
    const next = new Set([id]);
    reached.forEach(r => next.add(r));
    // nodes adjacent to a reached node but dropped stay hidden; id itself stays visible as the collapse point
    return { vis: next, hidden: vis.size - next.size };
  }

  // Overview layout: columns by type. Returns {pos:{id:{x,y}}, width, height}.
  function layoutColumns(ids, ix, NW, NH, GAP, COLW) {
    const cols = {};
    ids.forEach(id => (cols[TYPE_COL[ix.nodes.get(id).type] ?? 4] ||= []).push(id));
    const used = Object.keys(cols).map(Number).sort((a, b) => a - b), pos = {};
    let rows = 1;
    used.forEach((c, ci) => { cols[c].forEach((id, i) => { pos[id] = { x: 8 + ci * COLW, y: 8 + i * (NH + GAP) }; }); rows = Math.max(rows, cols[c].length); });
    return { pos, width: used.length * COLW, height: 16 + rows * (NH + GAP) };
  }

  // Focus layout: focus in the middle, incoming relationships on the left, outgoing on the right, other visible nodes
  // placed beyond the side of the node they hang off. Layers come from BFS over visible nodes only.
  function layoutFocus(ids, ix, focus, NW, NH, GAP, COLW) {
    const vis = new Set(ids), side = new Map([[focus, 0]]), layer = new Map([[focus, 0]]), queue = [focus];
    while (queue.length) {
      const cur = queue.shift();
      for (const x of neighbours(ix, cur)) {
        if (!vis.has(x.other) || layer.has(x.other)) continue;
        layer.set(x.other, layer.get(cur) + 1);
        side.set(x.other, cur === focus ? (x.dir === 'in' ? -1 : 1) : side.get(cur));
        queue.push(x.other);
      }
    }
    const buckets = new Map();                       // key `${side}:${layer}`
    ids.forEach(id => {
      if (id === focus) return;
      const l = layer.get(id) ?? 1, s = side.get(id) ?? 1;
      const k = s + ':' + l; if (!buckets.has(k)) buckets.set(k, []); buckets.get(k).push(id);
    });
    const maxL = Math.max(1, ...[...buckets.keys()].map(k => +k.split(':')[1]));
    const cx = 8 + maxL * COLW;
    const pos = {}; let rows = 1;
    pos[focus] = { x: cx, y: 8 };
    buckets.forEach((arr, k) => {
      const [s, l] = k.split(':').map(Number);
      arr.sort((a, b) => a.localeCompare(b)).forEach((id, i) => { pos[id] = { x: cx + s * l * COLW, y: 8 + i * (NH + GAP) }; });
      rows = Math.max(rows, arr.length);
    });
    pos[focus].y = 8 + Math.max(0, (rows - 1)) * (NH + GAP) / 2;      // centre the focus vertically
    return { pos, width: 2 * maxL * COLW + COLW, height: 16 + rows * (NH + GAP) };
  }

  // View transform {k,x,y}: screen = world * k + (x,y)
  function fit(width, height, vw, vh, pad) {
    const p = pad == null ? 12 : pad;
    // never shrink below a readable scale: when the graph is wider than the pane it is left-aligned and pannable instead
    const k = Math.max(0.85, Math.min(1.2, Math.min((vw - 2 * p) / Math.max(1, width), (vh - 2 * p) / Math.max(1, height))));
    return { k, x: width * k > vw - 2 * p ? p : (vw - width * k) / 2, y: p };          // top-aligned: no dead space above the graph
  }
  function zoomAt(t, factor, cx, cy, kmin, kmax) {
    const k = Math.max(kmin || 0.2, Math.min(kmax || 3, t.k * factor)), r = k / t.k;
    return { k, x: cx - (cx - t.x) * r, y: cy - (cy - t.y) * r };
  }
  function pan(t, dx, dy) { return { k: t.k, x: t.x + dx, y: t.y + dy }; }

  const api = { TYPE_COL, index, degree, neighbours, initialVisible, expand, collapse, layoutColumns, layoutFocus, fit, zoomAt, pan };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.IntelGraph = api;
})(typeof window !== 'undefined' ? window : globalThis);
