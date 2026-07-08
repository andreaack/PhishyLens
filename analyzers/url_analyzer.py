"""
PhishyLens v2
analyzers/url_analyzer.py — URL Risk Analyzer
"""

import time
import uuid
import urllib.parse
from utils.threat_intel import quick_url_findings, enrich_domain, lookup_url_intel
from utils.scoring import calculate_score, score_to_verdict, build_risk_breakdown, correlate_evidence


def analyze_url(url: str) -> dict:
    start = time.time()
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    timeline = [
        {"step": "Input Validation",  "status": "complete", "detail": "URL format validated and normalized"},
        {"step": "URL Normalization",  "status": "complete", "detail": f"Resolved to: {url}"},
    ]

    findings = quick_url_findings(url)
    timeline.append({"step": "Detection Engine", "status": "complete",
                     "detail": f"{len(findings)} heuristic indicator(s) detected"})

    intel = lookup_url_intel(url)
    findings.extend(intel.get("intel_findings", []))
    timeline.append({"step": "Threat Intelligence", "status": "complete",
                     "detail": f"{len(intel.get('intel_findings', []))} threat intel hit(s)"})

    parsed = urllib.parse.urlparse(url)
    domain = parsed.netloc or url

    score   = calculate_score(findings)
    verdict = score_to_verdict(score)

    timeline.append({"step": "Risk Assessment", "status": "complete",
                     "detail": f"Risk score: {score}% — {verdict}"})
    timeline.append({"step": "Final Report", "status": "complete", "detail": "Analysis complete"})

    if not findings:
        findings.append({
            "severity":    "LOW",
            "name":        "No Indicators Detected",
            "evidence":    domain,
            "description": "No phishing or malware indicators were detected in this URL.",
            "confidence":  10,
            "why_it_matters": "Clean results mean no known threat patterns matched. Novel or zero-day phishing pages may not yet be in threat databases.",
            "recommendation": "Proceed with caution if received unsolicited. Verify sender identity through separate channels.",
            "false_positive_possibility": "N/A",
            "reference": "",
        })

    domain_info          = enrich_domain(domain, verdict)
    risk_breakdown       = build_risk_breakdown(findings)
    evidence_correlation = correlate_evidence(findings)
    iocs                 = _extract_iocs(url, parsed, domain)
    duration_ms          = int((time.time() - start) * 1000)

    recommended_action = {
        "MALICIOUS":  "Block immediately. Do not visit this URL. Report to security team and audit systems that may have already accessed it.",
        "SUSPICIOUS": "Treat as untrusted. Verify through alternative channels before proceeding. Consider sandbox detonation.",
        "BENIGN":     "No immediate action required. Standard security hygiene applies.",
    }.get(verdict, "Exercise caution.")

    return {
        "verdict":              verdict,
        "score":                score,
        "mode":                 "url",
        "input":                url,
        "findings":             findings,
        "domain_info":          domain_info,
        "summary":              _build_summary(verdict, score, domain),
        "intel_sources":        intel.get("intel_sources", {}),
        "risk_breakdown":       risk_breakdown,
        "evidence_correlation": evidence_correlation,
        "iocs":                 iocs,
        "timeline":             timeline,
        "recommended_action":   recommended_action,
        "scan_id":              str(uuid.uuid4())[:8].upper(),
        "confidence":           _calc_confidence(findings, intel),
        "duration_ms":          duration_ms,
    }


def _build_summary(verdict: str, score: int, domain: str) -> str:
    summaries = {
        "MALICIOUS":  f"'{domain}' exhibits multiple high-confidence threat indicators. Risk score: {score}%. Immediate action recommended.",
        "SUSPICIOUS": f"'{domain}' shows anomalous patterns but lacks conclusive evidence. Risk score: {score}%. Further investigation warranted.",
        "BENIGN":     f"'{domain}' passed all primary integrity checks. Risk score: {score}%.",
    }
    return summaries.get(verdict, f"Analysis complete. Risk score: {score}%.")


def _extract_iocs(url: str, parsed, domain: str) -> dict:
    import re
    iocs = {"urls": [url], "domains": [], "ips": [], "paths": []}
    if domain:
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', domain):
            iocs["ips"].append(domain)
        else:
            iocs["domains"].append(domain)
    if parsed.path and parsed.path != '/':
        iocs["paths"].append(parsed.path)
    return iocs


def _calc_confidence(findings: list, intel: dict) -> int:
    base = 60
    intel_sources = intel.get("intel_sources", {})
    active = sum(1 for s in intel_sources.values() if s.get("available"))
    base += active * 10
    if findings:
        base += min(len(findings) * 3, 15)
    return min(base, 98)
