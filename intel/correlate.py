"""Explainable correlation: declarative rules over signals derived from deterministic findings and intel.

Every fired rule lists WHY: which findings were required, which raised confidence, which provided external
corroboration and which contradicted it. No hidden weights: `assess()` shows each adjustment as its own row.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .verdict import is_context_source, origin_of

# finding-name pattern -> signal
SIGNAL_PATTERNS = [
    ("newly_registered",       r"^Newly Registered Domain"),
    ("brand_impersonation",    r"^(Brand Impersonation|Display Name Brand Spoofing)"),
    ("reply_to_mismatch",      r"^Reply-To Hijack"),
    ("credential_harvest",     r"^(Deceptive Keywords Detected|IP Address in URL)"),
    ("auth_failure",           r"^(SPF|DKIM|DMARC)\b.*(Failed|Fail)|^Return-Path / From Mismatch|^Missing Sender Authentication"),
    ("disposable_domain",      r"^Suspicious (Free|Sender) TLD"),
    ("urgency",                r"^Urgency"),
    ("suspicious_redirect",    r"^(Suspicious Redirect Destination|Redirect Chain Detected|Shortened URL)"),
    ("malicious_reputation",   r"Flagged as Malicious|Abuse History Confirmed|Found in Threat Pulses|Active IOC Match|"
                               r"Extracted IP Has Bad Reputation|Attachment Hash Known Malicious|Hash Matches Known Malware"),
    ("malicious_attachment",   r"^Attachment Hash Known Malicious|^(Double|Dangerous|Risky).*(Extension|Attachment)"),
    ("ssh_bruteforce",         r"Brute Force"),
    ("login_after_failures",   r"^Successful Login After Failures"),
    ("suspicious_command",     r"^PowerShell |Command Injection|Web Shell|Log4Shell|Download Cradle"),
    ("privilege_escalation",   r"(?i)privilege|sudo|setuid"),
]
_COMPILED = [(s, re.compile(p)) for s, p in SIGNAL_PATTERNS]


def signals_from_findings(findings) -> dict:
    """signal -> [finding names]"""
    out: dict = {}
    for f in findings or []:
        for sig, rx in _COMPILED:
            if rx.search(str(f.get("name", ""))):
                out.setdefault(sig, []).append(f.get("name"))
    return out


@dataclass
class Rule:
    id: str
    title: str
    modes: tuple
    required: tuple = ()                 # all must be present
    any_of: tuple = ()                   # at least `min_any` must be present
    min_any: int = 0
    boosters: tuple = ()                 # each present one raises confidence
    mitre: str = ""
    text: str = ""
    high_when: int = 4                   # distinct signals needed for HIGH confidence


RULES = [
    Rule("phishing-infrastructure", "High-confidence phishing", ("url", "email"),
         any_of=("newly_registered", "brand_impersonation", "reply_to_mismatch", "credential_harvest", "malicious_reputation"),
         min_any=3, boosters=("auth_failure", "disposable_domain", "suspicious_redirect"), mitre="T1566",
         text="Several independent phishing indicators coincide on the same artifact."),
    Rule("credential-harvest", "Credential-harvesting campaign", ("url", "email"),
         required=("brand_impersonation", "credential_harvest"), boosters=("malicious_reputation", "newly_registered"),
         mitre="T1566.002", text="Brand impersonation plus deceptive keywords / raw-IP hosting is typical of credential phishing.", high_when=3),
    Rule("disposable-social-engineering", "Social engineering via disposable domain", ("url", "email"),
         required=("disposable_domain", "urgency"), mitre="T1566", text="Low-cost domain combined with pressure language suggests a volume campaign.", high_when=9),
    Rule("malware-delivery", "Malware delivery by email", ("email",),
         required=("malicious_attachment",), any_of=("auth_failure", "reply_to_mismatch", "brand_impersonation", "malicious_reputation"),
         min_any=1, mitre="T1566.001", text="A malicious attachment arrived with sender-trust anomalies.", high_when=2),
    Rule("possible-compromise", "Possible account / host compromise", ("logs",),
         required=("ssh_bruteforce", "login_after_failures"), boosters=("suspicious_command", "privilege_escalation"),
         mitre="T1110 / T1078", text="Brute force followed by a successful login; follow-on activity raises concern.", high_when=3),
]

CONF_ORDER = ["low", "medium", "high"]


def correlate(result: dict, extra_signals: dict | None = None) -> list:
    """Return fired rules with explainable contributions."""
    mode = result.get("mode", "")
    findings = result.get("findings") or []
    sig = signals_from_findings(findings)
    for k, v in (extra_signals or {}).items():
        sig.setdefault(k, []).extend(v)
    sources = source_summary(result)
    fired = []
    for r in RULES:
        if mode not in r.modes:
            continue
        if any(s not in sig for s in r.required):
            continue
        hit_any = [s for s in r.any_of if s in sig]
        if len(hit_any) < r.min_any:
            continue
        if not (r.required or r.any_of):
            continue
        contrib = []
        for s in r.required:
            contrib.append({"role": "required", "signal": s, "findings": sorted(set(sig[s])),
                            "text": f"{', '.join(sorted(set(sig[s])))} established the {s.replace('_', ' ')} condition."})
        for s in hit_any:
            contrib.append({"role": "required" if not r.required else "supporting", "signal": s, "findings": sorted(set(sig[s])),
                            "text": f"{', '.join(sorted(set(sig[s])))} contributed ({s.replace('_', ' ')})."})
        boosters = [s for s in r.boosters if s in sig]
        for s in boosters:
            contrib.append({"role": "booster", "signal": s, "findings": sorted(set(sig[s])),
                            "text": f"{', '.join(sorted(set(sig[s])))} increased confidence."})
        corroboration = sources["flagged"]
        if len(corroboration) >= 2:
            contrib.append({"role": "corroboration", "signal": "external_intelligence", "findings": [],
                            "text": f"{len(corroboration)} independent intelligence sources flag it: {', '.join(corroboration)}."})
        elif len(corroboration) == 1:
            contrib.append({"role": "corroboration", "signal": "external_intelligence", "findings": [],
                            "text": f"One intelligence source flags it ({corroboration[0]}); not independently corroborated."})
        for c in sources["clear"]:
            contrib.append({"role": "contradiction", "signal": "external_intelligence", "findings": [],
                            "text": f"{c} reports it clear (absence of a detection is weak evidence)."})
        distinct = len(set(r.required) | set(hit_any)) + len(boosters) + (1 if len(corroboration) >= 2 else 0)
        level = 2 if distinct >= r.high_when else 1
        if sources["clear"] and not corroboration:
            level = max(0, level - 1)
        fired.append({"id": r.id, "title": r.title, "confidence": CONF_ORDER[level], "mitre": r.mitre,
                      "explanation": r.text, "contributions": contrib,
                      "findings": sorted({n for c in contrib for n in c["findings"]})})
    return fired


def source_summary(result: dict) -> dict:
    """Independent origins that flagged / cleared / could not answer, from the analyzer's own intel_sources."""
    try:
        from utils.threat_intel import source_outcome
    except Exception:
        return {"flagged": [], "clear": [], "unavailable": []}
    buckets = {"flagged": set(), "clear": set(), "unavailable": set()}
    for key, r in (result.get("intel_sources") or {}).items():
        if isinstance(r, dict) and not is_context_source(r.get("source") or key):
            buckets[source_outcome(r)].add(origin_of(str(r.get("source") or key)))
    return {k: sorted(v) for k, v in buckets.items()}


def assess(result: dict, fired: list) -> dict:
    """Proposed intel-corroborated score as explicit rows. Does NOT mutate result['score'] / ['verdict']."""
    base = int(result.get("score", 0) or 0)
    src = source_summary(result)
    rows = []
    n_flag, n_clear = len(src["flagged"]), len(src["clear"])
    if n_flag >= 2:
        pts = min(12, 6 * (n_flag - 1))
        rows.append({"kind": "corroboration", "points": pts, "label": "Independent intelligence corroboration",
                     "why": f"{n_flag} independent sources flag it: {', '.join(src['flagged'])}."})
    if n_flag == 1 and n_clear >= 2:
        pts = -min(8, 3 * n_clear)
        rows.append({"kind": "conflict", "points": pts, "label": "Conflicting intelligence",
                     "why": f"Only {src['flagged'][0]} flags it while {', '.join(src['clear'])} report it clear."})
    high = [r for r in fired if r["confidence"] == "high"]
    if high:
        rows.append({"kind": "correlation", "points": 5, "label": "High-confidence correlation",
                     "why": f"Rule '{high[0]['title']}' fired with multiple independent signals."})
    delta = sum(r["points"] for r in rows)
    adjusted = max(2, min(97, base + delta)) if rows else base
    applied = adjusted - base
    if rows and applied != delta:                      # clamped by the 2..97 range: show it, keep rows summing exactly
        rows.append({"kind": "clamp", "points": applied - delta, "label": "Score range limit", "why": "Scores stay within 2-97."})
    from utils.scoring import score_to_verdict
    return {"base_score": base, "adjusted_score": adjusted, "adjustments": rows,
            "verdict_base": result.get("verdict"), "verdict_adjusted": score_to_verdict(adjusted) if rows else result.get("verdict"),
            "sums_exactly": base + sum(r["points"] for r in rows) == adjusted}
