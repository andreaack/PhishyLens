"""Glue: build the `intel` block for a finished result, merge pivot output, and shape graph views."""
from __future__ import annotations

from .correlate import assess, correlate
from .extract import extract_graph, finding_index
from .models import Assertion, Graph, Observable, Relationship, classify_value, observable_id
from .verdict import assertions_from_result, classify, history

MAX_GRAPH_NODES = 150
INTEL_VERSION = 1


def graph_from_dict(d: dict) -> Graph:
    """Rebuild a Graph from client/stored JSON, re-validating every field (input is untrusted)."""
    g = Graph()
    d = d if isinstance(d, dict) else {}
    nodes = d.get("nodes") if isinstance(d.get("nodes"), list) else []
    edges = d.get("edges") if isinstance(d.get("edges"), list) else []
    for n in nodes[:MAX_GRAPH_NODES * 4]:
        if not isinstance(n, dict) or not isinstance(n.get("type"), str) or not isinstance(n.get("value"), str):
            continue
        o = g.add(n["type"], n["value"], **({k: v for k, v in (n.get("attrs") or {}).items() if isinstance(k, str) and isinstance(v, (str, int, float, bool))}
                                            if isinstance(n.get("attrs"), dict) else {}))
        if o:
            for r in n.get("roles") or []:
                if isinstance(r, str) and r not in o.roles and len(o.roles) < 8:
                    o.roles.append(r[:80])
    for e in edges[:MAX_GRAPH_NODES * 8]:
        if isinstance(e, dict) and e.get("src") in g.nodes and e.get("dst") in g.nodes and isinstance(e.get("rel"), str):
            r = Relationship(e["src"], e["rel"][:40], e["dst"], source=str(e.get("source", ""))[:60] or "phishylens",
                             observed_at=str(e.get("observed_at", ""))[:30])
            g.edges.setdefault(r.id, r)
    return g


def assertions_from_dicts(items) -> list:
    out = []
    for a in (items if isinstance(items, list) else [])[:2000]:
        if isinstance(a, dict) and isinstance(a.get("observable"), str) and isinstance(a.get("source"), str):
            out.append(Assertion(observable=a["observable"], source=a["source"][:60],
                                 stance=a.get("stance") if a.get("stance") in ("supporting", "contradicting", "unavailable", "neutral") else "unavailable",
                                 summary=str(a.get("summary", ""))[:300], confidence=str(a.get("confidence", ""))[:10],
                                 observed_at=str(a.get("observed_at", ""))[:30], first_seen=str(a.get("first_seen", ""))[:30],
                                 last_seen=str(a.get("last_seen", ""))[:30], case=str(a.get("case", ""))[:40]))
    return out


def summarize(graph: Graph, assertions, related=None) -> dict:
    """Per-observable classification + history, keyed by observable id."""
    by: dict = {}
    for a in assertions:
        by.setdefault(a.observable, []).append(a)
    out = {}
    for oid, lst in by.items():
        if oid in graph.nodes:
            out[oid] = {**classify(lst), "history": history(lst, (related or {}).get(oid, 0))}
    return out


def build_intel(result: dict, case: str = "") -> dict:
    g = extract_graph(result)
    assertions = assertions_from_result(result, g, case)
    fired = correlate(result)
    d = g.to_dict()
    truncated = len(d["nodes"]) > MAX_GRAPH_NODES
    if truncated:
        keep = {n["id"] for n in d["nodes"][:MAX_GRAPH_NODES]}
        d = {"nodes": d["nodes"][:MAX_GRAPH_NODES], "edges": [e for e in d["edges"] if e["src"] in keep and e["dst"] in keep]}
    return {"version": INTEL_VERSION, "graph": d, "graph_truncated": truncated,
            "findings": finding_index(result), "assertions": [a.to_dict() for a in assertions],
            "verdicts": summarize(g, assertions), "correlation": fired, "assessment": assess(result, fired),
            "attack": [{"id": t.get("id"), "name": t.get("name")} for t in ((result.get("mitre") or {}).get("techniques") or [])[:30]]}


def attach_intel(result: dict) -> dict:
    """Additive and failure-proof: analysis must never break because the intel layer did."""
    try:
        result["intel"] = build_intel(result)
    except Exception as e:                                 # pragma: no cover - defensive
        result["intel"] = {"version": INTEL_VERSION, "error": f"intel layer unavailable: {type(e).__name__}"}
    return result


def graph_view(graph: Graph, verdicts: dict | None = None, focus: str | None = None, max_nodes: int = 60,
               types=None, relations=None) -> dict:
    """Readable subset: relevance-ranked, optionally focused on one observable and filtered by type/relation."""
    verdicts = verdicts or {}
    deg: dict = {}
    for e in graph.edges.values():
        deg[e.src] = deg.get(e.src, 0) + 1
        deg[e.dst] = deg.get(e.dst, 0) + 1

    def rank(n):
        v = (verdicts.get(n.id) or {}).get("classification", "")
        sev = 3 if v == "likely malicious" else 2 if v in ("disputed", "suspicious (single source)") else 0
        return (n.id == focus, sev, deg.get(n.id, 0))

    nodes = [n for n in graph.nodes.values() if not types or n.type in types or n.id == focus]
    if focus and focus in graph.nodes:
        nbrs = {focus} | {e.dst for e in graph.edges.values() if e.src == focus} | {e.src for e in graph.edges.values() if e.dst == focus}
        nodes = [n for n in nodes if n.id in nbrs]
    nodes = sorted(nodes, key=rank, reverse=True)[:max(1, min(max_nodes, 150))]
    keep = {n.id for n in nodes}
    edges = [e for e in graph.edges.values() if e.src in keep and e.dst in keep and (not relations or e.rel in relations)]
    return {"nodes": [{**n.to_dict(), "label": _label(n), "classification": (verdicts.get(n.id) or {}).get("classification", ""),
                       "degree": deg.get(n.id, 0)} for n in nodes],
            "edges": [e.to_dict() for e in edges],
            "hidden_nodes": max(0, len(graph.nodes) - len(nodes)),
            "relations": sorted({e.rel for e in graph.edges.values()}), "types": sorted({n.type for n in graph.nodes.values()})}


def _label(n: Observable) -> str:
    v = n.value
    if n.type == "url":
        v = v.split("://", 1)[-1]
    return v if len(v) <= 34 else v[:31] + "..."


def observable_detail(graph: Graph, oid: str, verdicts: dict, assertions, related_cases=None) -> dict | None:
    n = graph.nodes.get(oid)
    if not n:
        return None
    rels = [{"direction": "out" if e.src == oid else "in", "rel": e.rel, "source": e.source,
             "other": graph.nodes[e.dst if e.src == oid else e.src].to_dict()}
            for e in graph.edges.values() if oid in (e.src, e.dst) and e.src in graph.nodes and e.dst in graph.nodes][:60]
    mine = [a for a in assertions if a.observable == oid]
    v = verdicts.get(oid) or (summarize(graph, mine).get(oid) if mine else None)
    pivots = [{"action": "enrich", "label": "Enrich"}, {"action": "pivot", "label": "Pivot"}] if n.type in ("ipv4", "ipv6", "domain", "url", "hash") else []
    return {"observable": n.to_dict(), "verdict": v, "relationships": rels, "assertions": [a.to_dict() for a in mine],
            "related_cases": (related_cases or {}).get(oid, []), "pivot_actions": pivots}
