"""Unit tests for static/intel_graph.js (pure functions) executed under Node. Skipped when node is unavailable."""
import json
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JS = os.path.join(ROOT, "static", "intel_graph.js").replace("\\", "/")

HARNESS = r"""
const G = require(process.argv[1]);
const assert = require('assert');
const mk = (id, type) => ({ id, type, value: id });
const edges = (...e) => e.map(([s, r, d]) => ({ src: s, rel: r, dst: d, source: 't' }));
// artifact -> url -> domain -> ip1, ip2 ; domain -> ip3 ; artifact -> email ; ip1 -> mal ; cycle domain<->ip3
const graph = {
  nodes: [mk('a', 'artifact'), mk('u', 'url'), mk('d', 'domain'), mk('i1', 'ipv4'), mk('i2', 'ipv4'), mk('i3', 'ipv4'), mk('e', 'email'), mk('m', 'malware'), mk('t', 'technique')],
  edges: edges(['a', 'contains', 'u'], ['u', 'has-host', 'd'], ['d', 'resolves-to', 'i1'], ['d', 'resolves-to', 'i2'], ['d', 'resolves-to', 'i3'],
               ['i3', 'related-to', 'd'], ['a', 'contains', 'e'], ['i1', 'associated-with', 'm'], ['a', 'indicates', 't'], ['x', 'bad', 'y'], ['a', 'contains', 'a']),
};
const ix = G.index(graph);
const out = {};

// index ignores dangling edges and self loops
assert.strictEqual([...ix.out.values()].reduce((n, l) => n + l.length, 0), 9);   // 11 given; dangling + self-loop ignored
assert.strictEqual(G.degree(ix, 'd'), 5);

// initial visibility: root first, techniques excluded, cap respected, deterministic
const v1 = G.initialVisible(ix, n => 0, 4), v2 = G.initialVisible(ix, n => 0, 4);
assert.ok(v1.has('a') && !v1.has('t'));
assert.strictEqual(v1.size, 4);
assert.deepStrictEqual([...v1], [...v2]);
const rank = n => (n.id === 'm' ? 5 : 0);
assert.ok(G.initialVisible(ix, rank, 3).has('m'), 'high-priority node must be shown');

// expand reveals neighbours, bounded by cap, reports truncation
let vis = new Set(['a']);
let r = G.expand(vis, ix, 'a', null, null, 25);
assert.deepStrictEqual([...r.vis].sort(), ['a', 'e', 't', 'u']);
r = G.expand(new Set(['d']), ix, 'd', null, null, 2);
assert.strictEqual(r.added, 2); assert.ok(r.truncated >= 1);
// relation filter + hidden types
r = G.expand(new Set(['d']), ix, 'd', rel => rel === 'has-host', null, 25);
assert.deepStrictEqual([...r.vis].sort(), ['d', 'u']);
r = G.expand(new Set(['d']), ix, 'd', null, new Set(['ipv4']), 25);
assert.ok(![...r.vis].some(x => x.startsWith('i')));

// collapse: hide only what hangs off the collapsed node, keep nodes still connected to a root another way
let all = new Set(['a', 'u', 'd', 'i1', 'i2', 'i3', 'm']);
let c = G.collapse(all, ix, 'd', []);
assert.deepStrictEqual([...c.vis].sort(), ['a', 'd', 'u']);               // ips/malware only reachable through d
assert.strictEqual(c.hidden, 4);
// i3 also linked to d only -> hidden; but a node reachable via another visible route survives
const g2 = { nodes: graph.nodes.concat([mk('z', 'ipv4')]), edges: graph.edges.concat(edges(['u', 'related-to', 'z'], ['z', 'related-to', 'i1'])) };
const ix2 = G.index(g2);
c = G.collapse(new Set(['a', 'u', 'd', 'i1', 'z', 'm']), ix2, 'd', []);
assert.ok(c.vis.has('i1') && c.vis.has('z') && c.vis.has('m'), 'nodes with an alternative path must survive');
// collapse never removes the collapse point or roots
assert.ok(c.vis.has('d') && c.vis.has('a'));
// focus kept as a root
c = G.collapse(new Set(['a', 'u', 'd', 'i1']), ix, 'u', ['d']);
assert.ok(c.vis.has('d') && c.vis.has('i1'));

// cyclic graph: expand/collapse terminate
let big = new Set(graph.nodes.map(n => n.id));
G.collapse(big, ix, 'i3', []); G.expand(new Set(['d']), ix, 'i3', null, null, 25);

// layouts: no overlapping slots, focus centred, in left / out right
const ids = ['a', 'u', 'd', 'i1', 'i2', 'i3', 'm'];
const fl = G.layoutFocus(ids, ix, 'd', 176, 28, 10, 230);
assert.ok(fl.pos.u.x < fl.pos.d.x, 'incoming (url) on the left');
assert.ok(fl.pos.i1.x > fl.pos.d.x && fl.pos.i2.x > fl.pos.d.x, 'outgoing (ips) on the right');
assert.ok(fl.pos.a.x < fl.pos.u.x, 'second hop continues on the same side');
assert.ok(fl.pos.m.x > fl.pos.i1.x, 'malware sits beyond ip1');
const seen = new Set();
Object.values(fl.pos).forEach(p => { const k = p.x + ',' + Math.round(p.y); assert.ok(!seen.has(k), 'overlap at ' + k); seen.add(k); });
Object.values(fl.pos).forEach(p => assert.ok(p.x >= 0 && p.y >= 0));
const cl = G.layoutColumns(ids, ix, 176, 28, 10, 230);
const seen2 = new Set(); Object.values(cl.pos).forEach(p => { const k = p.x + ',' + p.y; assert.ok(!seen2.has(k)); seen2.add(k); });
assert.ok(cl.width > 0 && cl.height > 0);
// disconnected visible node still gets placed
const fl2 = G.layoutFocus(['d', 'e'], ix, 'd', 176, 28, 10, 230);
assert.ok(fl2.pos.e && Number.isFinite(fl2.pos.e.x));

// zoom / pan / fit math
let t = G.fit(1000, 400, 500, 300, 10);
assert.ok(t.k >= 0.85 && t.k <= 1.2);                     // readable floor
assert.strictEqual(t.x, 10);                              // wider than the pane: left-aligned and pannable, not shrunk
const small = G.fit(100, 50, 600, 400, 10);
assert.ok(small.x > 10 && small.k <= 1.2 && small.y === 10);   // small graphs: centred horizontally, top-aligned
const z = G.zoomAt({ k: 1, x: 0, y: 0 }, 2, 100, 50);
assert.strictEqual(z.k, 2);
assert.strictEqual(z.x, -100); assert.strictEqual(z.y, -50);                // point under cursor stays fixed
assert.strictEqual(G.zoomAt({ k: 3, x: 0, y: 0 }, 5, 0, 0).k, 3);          // clamped
assert.strictEqual(G.zoomAt({ k: 0.2, x: 0, y: 0 }, 0.1, 0, 0).k, 0.2);
assert.deepStrictEqual(G.pan({ k: 1, x: 5, y: 5 }, 10, -5), { k: 1, x: 15, y: 0 });
assert.ok(Number.isFinite(G.fit(0, 0, 0, 0).k));
console.log('ok');
"""


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class TestIntelGraphJs(unittest.TestCase):
    def test_pure_graph_functions(self):
        p = subprocess.run(["node", "-e", HARNESS, JS], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr[-1500:])
        self.assertIn("ok", p.stdout)


if __name__ == "__main__":
    unittest.main()
