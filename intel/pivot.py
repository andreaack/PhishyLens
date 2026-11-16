"""Bounded automated pivoting (breadth-first, level by level).

Safety properties (each covered by tests):
  * max depth / new-node / request / wall-clock limits, all clamped to hard maximums;
  * visited-set => duplicate suppression and cycle prevention (A->B->A never re-queries A);
  * private / reserved IPs are never sent to third parties;
  * every call goes through registry.run_step (cache, local rate limit, budget, timeout, error capture);
  * provider failures are recorded as steps, never swallowed and never fatal.
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from .budget import PivotLimits, RequestBudget, load_limits
from .models import Graph, Observable, classify_value
from .providers.registry import get_registry, run_step

PIVOTABLE = ("ipv4", "ipv6", "domain", "url", "hash")
DERIVABLE = PIVOTABLE + ("email", "malware", "vulnerability")      # types a provider may introduce (never artifact/technique)


def _valid_derived(typ: str, value: str) -> str | None:
    """Provider output is untrusted: accept only a known type whose value really is that type."""
    if not isinstance(value, str) or not value or len(value) > 2048 or typ not in DERIVABLE:
        return None
    if typ in ("malware", "vulnerability"):
        import re
        return typ if re.fullmatch(r"[\w .:/+-]{2,80}", value) else None
    actual = classify_value(value)
    if typ in ("ipv4", "ipv6") and actual in ("ipv4", "ipv6"):
        return actual
    return actual if actual == typ else None


import re as _re
MAX_RELATIONS_PER_STEP = 100
_REL_NAME = _re.compile(r"^[a-z][a-z-]{1,30}$")


def _safe_relations(items) -> list:
    """Provider output is untrusted: keep only well-formed (relation, type, value, direction) tuples, capped."""
    out = []
    for it in list(items or [])[:MAX_RELATIONS_PER_STEP]:
        if not isinstance(it, (tuple, list)) or len(it) != 4:
            continue
        rel, typ, val, direction = it
        if not (isinstance(rel, str) and isinstance(typ, str) and isinstance(val, str) and direction in ("in", "out")):
            continue
        out.append((rel if _REL_NAME.match(rel) else "related-to", typ, val, direction))
    return out


def _count_reasons(steps) -> dict:
    out: dict = {}
    for s in steps:
        if s.get("status") == "skipped" and s.get("reason"):
            out[s["reason"]] = out.get(s["reason"], 0) + 1
    return out


def stop_reasons(truncated, steps, limits, budget_used) -> list:
    """Plain-language explanation of why a pivot stopped or skipped work (empty when it simply finished)."""
    out = []
    if "max_depth" in truncated:
        out.append(f"maximum depth reached ({limits.max_depth}); deeper relationships were found but not queried")
    if "max_nodes" in truncated:
        out.append(f"node limit reached ({limits.max_nodes} new observables); further results were dropped")
    if "request_or_time_budget" in truncated or any("budget" in str(s.get("reason", "")) for s in steps):
        out.append(f"request or time budget used ({budget_used}/{limits.max_requests} requests, {limits.max_seconds:g}s limit)")
    limited = sorted({s.get("display") or s.get("provider") for s in steps if "rate limit" in str(s.get("reason", "")) or "backing off" in str(s.get("reason", ""))})
    if limited:
        out.append("provider rate limit: " + ", ".join(str(x) for x in limited))
    unconf = sorted({s.get("display") or s.get("provider") for s in steps if "not configured" in str(s.get("reason", ""))})
    if unconf:
        out.append("not configured (no API key): " + ", ".join(str(x) for x in unconf))
    if any("private" in str(s.get("reason", "")) for s in steps):
        out.append("private/reserved addresses are never queried")
    if any("opt-in" in str(s.get("reason", "")) for s in steps):
        out.append("providers that submit the indicator externally were skipped (opt-in only)")
    return out


def _public_ip(value: str) -> bool:
    try:
        from utils.threat_intel import is_public_ip
        return is_public_ip(value)
    except Exception:
        return False


def pivot(graph: Graph, seeds, registry=None, limits: PivotLimits | None = None, allow_unsafe: bool = False,
          provider_names=None, case: str = "", progress=None) -> dict:
    """Expand `graph` in place from `seeds` (observable ids). Returns {steps, assertions, summary}."""
    registry = registry or get_registry()
    limits = (limits or load_limits()).clamp()
    budget = RequestBudget(limits.max_requests, time.time() + limits.max_seconds)
    steps, assertions = [], []
    visited: set = set()
    new_nodes = 0
    truncated: list = []
    frontier = [s for s in seeds if s in graph.nodes]
    depth = 0
    start_nodes = set(graph.nodes)

    while frontier and depth <= limits.max_depth:
        tasks = []
        for oid in frontier:
            if oid in visited:
                continue
            visited.add(oid)
            obs = graph.nodes[oid]
            if obs.type not in PIVOTABLE:
                continue
            if obs.type in ("ipv4", "ipv6") and not _public_ip(obs.value):
                skip = {"provider": "-", "display": "-", "type": obs.type, "value": obs.value,
                        "status": "skipped", "reason": "private/reserved address is never queried", "depth": depth}
                steps.append(skip)
                if progress:
                    try:
                        progress(skip)
                    except Exception:
                        pass
                continue
            for p in registry.for_type(obs.type, include_unsafe=allow_unsafe):
                if provider_names and p.name not in provider_names:
                    continue
                tasks.append((obs, p))
        if not tasks:
            break

        def work(t):
            o, p = t
            return t, run_step(p, o.type, o.value, budget, timeout=limits.per_call_timeout, allow_unsafe=allow_unsafe)

        with ThreadPoolExecutor(max_workers=max(1, limits.workers)) as ex:
            outcomes = list(ex.map(work, tasks))

        next_frontier = []
        for (obs, prov), step in outcomes:
            step["depth"] = depth
            steps.append(step)
            if progress:
                try:
                    progress(step)
                except Exception:
                    pass
            res = step.get("result")
            if not isinstance(res, dict) or step["status"] == "skipped":
                continue
            assertions.append(prov.to_assertion(obs.id, res, case))
            if step["status"] != "completed":
                continue
            try:
                rels = _safe_relations(prov.extract_relationships(obs.type, obs.value, res))
            except Exception as e:                       # malformed provider output must not kill the job
                step["status"], step["reason"] = "failed", f"malformed relationship data ({type(e).__name__})"
                continue
            for rel, typ, val, direction in rels:
                other_type = _valid_derived(typ, val)
                if not other_type:
                    continue
                oid = Observable(other_type, val).id
                if oid not in graph.nodes:
                    if new_nodes >= limits.max_nodes:
                        if "max_nodes" not in truncated:
                            truncated.append("max_nodes")
                        continue
                    new_nodes += 1
                other = graph.add(other_type, val)
                if not other:
                    continue
                a, b = (obs, other) if direction == "out" else (other, obs)
                graph.link(a, rel, b, source=prov.display)
                if other.id not in visited and other.type in PIVOTABLE:
                    if depth < limits.max_depth:
                        next_frontier.append(other.id)
                    elif "max_depth" not in truncated:
                        truncated.append("max_depth")
        if budget.expired():
            truncated.append("request_or_time_budget")
            break
        frontier = list(dict.fromkeys(next_frontier))
        depth += 1

    counts = {k: sum(1 for s in steps if s["status"] == k) for k in ("completed", "failed", "skipped")}
    return {
        "steps": steps,
        "assertions": assertions,
        "new_nodes": sorted(set(graph.nodes) - start_nodes),
        "summary": {"requests_used": budget.used, "max_requests": limits.max_requests, "depth_limit": limits.max_depth,
                    "observables_queried": len(visited), "truncated": sorted(set(truncated)), **counts,
                    "stopped_because": stop_reasons(set(truncated), steps, limits, budget.used),
                    "skipped_reasons": _count_reasons(steps)},
    }
