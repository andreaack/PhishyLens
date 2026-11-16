"""Provenance-aware classification. Disagreement between sources is preserved and explained, never averaged away."""
from __future__ import annotations

from .models import Assertion

# Providers that share an upstream dataset count once when judging independence.
ORIGIN = {"threatfox": "abuse.ch", "malwarebazaar": "abuse.ch", "virustotal_relations": "virustotal",
          "otx_passive_dns": "otx", "ThreatFox": "abuse.ch", "MalwareBazaar": "abuse.ch"}


# Context-only sources describe infrastructure (hosting/proxy flags, registration dates, exposed ports); they are not
# reputation votes, so they must never count as supporting/contradicting evidence or as corroboration.
CONTEXT_SOURCES = {"ip-api.com", "RDAP", "Shodan InternetDB", "VirusTotal (relations)", "OTX (passive DNS)"}


def is_context_source(source: str) -> bool:
    return str(source) in CONTEXT_SOURCES


def origin_of(source: str) -> str:
    return ORIGIN.get(source, source)


def classify(assertions) -> dict:
    """Explainable classification of one observable from its assertions."""
    sup = [a for a in assertions if a.stance == "supporting"]
    con = [a for a in assertions if a.stance == "contradicting"]
    una = [a for a in assertions if a.stance == "unavailable"]
    neu = [a for a in assertions if a.stance == "neutral"]
    sup_origins = {origin_of(a.source) for a in sup}
    con_origins = {origin_of(a.source) for a in con}
    strong = any(a.confidence == "high" for a in sup)

    if sup and con:
        label = "disputed"
        why = (f"{len(sup_origins)} source(s) flag it ({', '.join(sorted(sup_origins))}) while "
               f"{len(con_origins)} report it clear ({', '.join(sorted(con_origins))}). Not treated as malicious without corroboration.")
        if strong and len(sup_origins) >= 2:
            label, why = "likely malicious", why + " Two or more independent sources agree, including a high-confidence one."
    elif len(sup_origins) >= 2 or (sup and strong):
        label = "likely malicious"
        why = f"Flagged by {len(sup_origins)} independent source(s): {', '.join(sorted(sup_origins))}."
    elif sup:
        label = "suspicious (single source)"
        why = f"Flagged only by {', '.join(sorted(sup_origins))} with low confidence; no corroboration."
    elif con:
        label = "no malicious indicators"
        why = f"Checked clear by {', '.join(sorted(con_origins))}. Absence of detections is not proof of safety."
    else:
        label, why = "unknown", "No source returned a usable answer."
    if una:
        why += f" Unavailable: {', '.join(sorted({a.source for a in una}))}."
    return {"classification": label, "explanation": why,
            "supporting": [a.to_dict() for a in sup], "contradicting": [a.to_dict() for a in con],
            "unavailable": [a.to_dict() for a in una], "context": [a.to_dict() for a in neu],
            "conflict": bool(sup and con), "independent_supporting": len(sup_origins)}


def history(assertions, related_cases: int = 0) -> dict:
    """first/last seen only from provider-supplied dates; None when nobody supplied one (never fabricated)."""
    firsts = sorted(a.first_seen for a in assertions if a.first_seen)
    lasts = sorted(a.last_seen for a in assertions if a.last_seen)
    return {"first_seen": firsts[0] if firsts else None, "last_seen": lasts[-1] if lasts else None,
            "observation_count": len(assertions), "source_count": len({a.source for a in assertions}),
            "related_case_count": related_cases}


def assertions_from_result(result: dict, graph, case: str = "") -> list:
    """Turn the analyzer's existing `intel_sources` into provenance assertions for the right observable."""
    from utils.threat_intel import source_outcome
    from .models import observable_id, classify_value
    from .providers.base import IntelligenceProvider
    subject_type = {"url": "url", "hash": "hash", "ip": classify_value(str(result.get("input", ""))) or "ipv4"}.get(result.get("mode"))
    if not subject_type:
        return []
    subject = observable_id(subject_type, str(result.get("input", "")))
    out = []
    helper = IntelligenceProvider()
    for key, r in sorted((result.get("intel_sources") or {}).items()):     # sorted: provider threads finish in any order
        if not isinstance(r, dict):
            continue
        outcome = source_outcome(r)
        stance, conf = helper.stance(dict(r, neutral=True) if is_context_source(r.get("source") or key) else r)
        a = Assertion(observable=subject, source=str(r.get("source") or key), stance=stance, confidence=conf,
                      summary=str(r.get("detail") or r.get("error") or outcome)[:300], case=case,
                      first_seen=str(r.get("first_seen") or ""),
                      meta={k: r[k] for k in ("malicious_engines", "total_engines", "pulse_count", "abuse_score", "malware") if k in r})
        from .models import now_iso
        a.observed_at = now_iso()
        out.append(a)
    return out
