VERDICT_MALICIOUS  = "MALICIOUS"
VERDICT_SUSPICIOUS = "SUSPICIOUS"
VERDICT_BENIGN     = "BENIGN"

# Legacy aliases (DB backward compat)
VERDICT_GUILTY  = VERDICT_MALICIOUS
VERDICT_POI     = VERDICT_SUSPICIOUS
VERDICT_CLEARED = VERDICT_BENIGN

# Score thresholds
MALICIOUS_THRESHOLD  = 65
BENIGN_THRESHOLD     = 30

# Severity → weight
SEVERITY_WEIGHTS = {
    "CRITICAL": 25,
    "HIGH":     16,
    "MEDIUM":    8,
    "LOW":       3,
}

# Risk category weights (must sum to 100)
RISK_CATEGORIES = {
    "url_structure":       {"label": "URL Structure",         "weight": 20},
    "domain_intelligence": {"label": "Domain Intelligence",   "weight": 25},
    "threat_intelligence": {"label": "Threat Intelligence",   "weight": 25},
    "ssl_certificate":     {"label": "SSL / TLS",             "weight": 10},
    "redirects":           {"label": "Redirects",             "weight": 10},
    "keywords":            {"label": "Keyword Analysis",      "weight": 10},
}

# Finding name → risk category mapping
FINDING_CATEGORY_MAP = {
    "IP Address in URL":               "url_structure",
    "Suspicious Free TLD":             "url_structure",
    "Excessive Subdomains":            "url_structure",
    "Unencrypted Channel":             "ssl_certificate",
    "Brand Impersonation":             "url_structure",
    "Deceptive Keywords Detected":     "keywords",
    "Missing Sender Authentication":   "domain_intelligence",
    "Urgency Manipulation":            "keywords",
    "Malicious URL in Body":           "threat_intelligence",
    "Sender Domain Spoofing":          "domain_intelligence",
}


def score_to_verdict(score: int) -> str:
    if score >= MALICIOUS_THRESHOLD:
        return VERDICT_MALICIOUS
    if score <= BENIGN_THRESHOLD:
        return VERDICT_BENIGN
    return VERDICT_SUSPICIOUS


def calculate_score(findings: list) -> int:
    if not findings:
        return 5
    raw = sum(SEVERITY_WEIGHTS.get(f.get("severity", "LOW"), 3) for f in findings)
    score = min(int(raw * 1.8), 97)
    return max(score, 2)


def build_risk_breakdown(findings: list) -> list:
    """Return per-finding score breakdown rows."""
    rows = []
    for f in findings:
        sev = f.get("severity", "LOW")
        pts = SEVERITY_WEIGHTS.get(sev, 3)
        rows.append({
            "source":   f.get("name", "Unknown"),
            "detail":   f.get("evidence", ""),
            "severity": sev,
            "points":   f"+{pts}",
            "flagged":  sev in ("CRITICAL", "HIGH"),
            "category": FINDING_CATEGORY_MAP.get(f.get("name", ""), "threat_intelligence"),
        })
    return rows


def build_score_breakdown(findings: list) -> list:
    """Legacy alias."""
    return build_risk_breakdown(findings)


def correlate_evidence(findings: list) -> list:
    """
    Group findings into threat scenarios (evidence correlation).
    Returns a list of correlation objects.
    """
    critical_count = sum(1 for f in findings if f.get("severity") == "CRITICAL")
    high_count     = sum(1 for f in findings if f.get("severity") == "HIGH")
    names          = {f.get("name", "") for f in findings}

    correlations = []

    if "Brand Impersonation" in names and ("Deceptive Keywords Detected" in names or "IP Address in URL" in names):
        correlations.append({
            "scenario": "Credential Harvesting Campaign",
            "confidence": "HIGH",
            "description": "Brand impersonation combined with deceptive keywords or direct IP usage is a hallmark of credential phishing infrastructure.",
            "indicators": ["Brand Impersonation", "Deceptive Keywords Detected", "IP Address in URL"],
            "mitre": "T1566.002 — Spearphishing Link",
        })

    if "Suspicious Free TLD" in names and "Urgency Manipulation" in names:
        correlations.append({
            "scenario": "Social Engineering via Disposable Domain",
            "confidence": "MEDIUM",
            "description": "Free/disposable TLD combined with urgency language suggests a low-cost phishing campaign designed for volume.",
            "indicators": ["Suspicious Free TLD", "Urgency Manipulation"],
            "mitre": "T1566.001 — Spearphishing Attachment",
        })

    if critical_count >= 2:
        correlations.append({
            "scenario": "High-Confidence Phishing Infrastructure",
            "confidence": "HIGH",
            "description": f"{critical_count} critical indicators detected simultaneously — consistent with purpose-built phishing infrastructure.",
            "indicators": [f.get("name") for f in findings if f.get("severity") == "CRITICAL"],
            "mitre": "T1598 — Phishing for Information",
        })

    if not correlations and (critical_count + high_count) >= 1:
        correlations.append({
            "scenario": "Suspicious Activity Detected",
            "confidence": "LOW",
            "description": "One or more elevated-severity indicators were found. Treat with caution and verify before interaction.",
            "indicators": [f.get("name") for f in findings if f.get("severity") in ("CRITICAL", "HIGH")],
            "mitre": "T1566 — Phishing",
        })

    return correlations


def build_verdict(score: int, findings: list = None, threat_type: str = "general") -> dict:
    verdict = score_to_verdict(score)

    if score >= 80:
        severity = "CRITICAL"
    elif score >= 65:
        severity = "HIGH"
    elif score >= 50:
        severity = "HIGH"
    elif score >= 35:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    color = "danger" if score >= 65 else "warning" if score >= 35 else "success"

    labels = {
        VERDICT_MALICIOUS:  f"Threat confirmed at {score}% confidence. Immediate action recommended.",
        VERDICT_SUSPICIOUS: f"Suspicious activity at {score}% confidence. Further investigation warranted.",
        VERDICT_BENIGN:     f"No significant threat detected. Risk score: {score}%.",
    }

    return {
        "verdict":        verdict,
        "score":          score,
        "severity":       severity,
        "color":          color,
        "threat_type":    threat_type,
        "summary":        labels.get(verdict, f"Analysis complete. Score: {score}%"),
        "findings":       findings or [],
    }


def score_summary(verdict: str, score: int, mode: str) -> str:
    labels = {
        VERDICT_MALICIOUS:  f"Threat confirmed at {score}% confidence. Immediate action recommended.",
        VERDICT_SUSPICIOUS: f"Suspicious at {score}% confidence. Further investigation warranted.",
        VERDICT_BENIGN:     f"No significant threat detected. Risk score: {score}%.",
    }
    return labels.get(verdict, f"Analysis complete. Score: {score}%")
