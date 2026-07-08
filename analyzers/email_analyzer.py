"""
PhishyLens v2
analyzers/email_analyzer.py — Email Risk Analyzer
"""

import re
import uuid
import time
from utils.scoring import calculate_score, score_to_verdict, build_risk_breakdown, correlate_evidence

URGENCY_PATTERNS = re.compile(
    r'\b(urgent|immediately|suspended|limited|verify|24 hours|48 hours|confirm|expires|locked|action required)\b',
    re.IGNORECASE
)
URL_PATTERN     = re.compile(r'https?://[^\s"\'<>]+')
EMAIL_PATTERN   = re.compile(r'From:.*<(.+?)>')
SUBJECT_PATTERN = re.compile(r'Subject:\s*(.+)')


def analyze_email(email_text: str) -> dict:
    start    = time.time()
    findings = []

    # Sender spoofing
    sender_match = EMAIL_PATTERN.search(email_text)
    if sender_match:
        sender_addr   = sender_match.group(1)
        sender_domain = sender_addr.split('@')[-1] if '@' in sender_addr else ''
        if re.search(r'\.(tk|ml|ga|xyz|ru|cn)$', sender_domain):
            findings.append({
                "severity":    "CRITICAL",
                "name":        "Sender Domain Spoofing",
                "evidence":    sender_addr,
                "description": "Sending domain uses a free or suspicious TLD — common in spoofing attacks.",
                "confidence":  88,
                "why_it_matters": "Attackers register disposable domains with free TLDs to send phishing emails that appear legitimate at first glance.",
                "recommendation": "Do not interact with this email. Verify sender through a separate communication channel.",
                "false_positive_possibility": "Low — legitimate services rarely use these TLDs for transactional email.",
                "reference": "MITRE ATT&CK T1566.001",
            })

    # Embedded URLs
    urls = URL_PATTERN.findall(email_text)
    for url in urls[:3]:
        if re.search(r'\.(tk|ml|ga|xyz)', url) or re.search(r'verify|login|secure', url, re.I):
            findings.append({
                "severity":    "HIGH",
                "name":        "Malicious URL in Body",
                "evidence":    url[:80],
                "description": "Suspicious URL embedded in message — likely a credential harvesting page.",
                "confidence":  80,
                "why_it_matters": "Embedded phishing links are the most common delivery mechanism for credential theft. The URL pattern matches known phishing templates.",
                "recommendation": "Do not click. Copy the URL and analyze it separately using the URL analyzer.",
                "false_positive_possibility": "Medium — some legitimate marketing emails use redirect links.",
                "reference": "MITRE ATT&CK T1566.002",
            })
            break

    # Urgency language
    urgency = URGENCY_PATTERNS.findall(email_text)
    if urgency:
        findings.append({
            "severity":    "HIGH",
            "name":        "Urgency / Pressure Manipulation",
            "evidence":    ", ".join(set(urgency[:4])),
            "description": "Message uses psychological pressure to override the recipient's critical thinking.",
            "confidence":  75,
            "why_it_matters": "Creating a false sense of urgency is a core social engineering technique. It bypasses rational evaluation and triggers impulsive action.",
            "recommendation": "Pause before acting. Verify the request through official channels — legitimate organizations do not demand immediate action via email alone.",
            "false_positive_possibility": "Medium — legitimate service alerts may also use urgency language.",
            "reference": "MITRE ATT&CK T1598",
        })

    # Missing email authentication
    if 'DKIM' not in email_text and 'SPF' not in email_text:
        findings.append({
            "severity":    "MEDIUM",
            "name":        "Missing Sender Authentication",
            "evidence":    "No SPF/DKIM headers detected",
            "description": "Email authentication headers are absent — sender identity cannot be cryptographically verified.",
            "confidence":  65,
            "why_it_matters": "SPF and DKIM allow mail servers to verify that an email genuinely came from the claimed domain. Their absence means the sender could be anyone.",
            "recommendation": "Treat sender identity as unverified. Cross-reference with expected communication channels.",
            "false_positive_possibility": "High — many legitimate mail servers still do not implement DKIM/SPF, especially smaller organizations.",
            "reference": "RFC 7208 (SPF), RFC 6376 (DKIM)",
        })

    score   = calculate_score(findings) if findings else 8
    verdict = score_to_verdict(score)

    subject_match = SUBJECT_PATTERN.search(email_text)
    subject_str   = subject_match.group(1) if subject_match else 'Unknown Subject'

    risk_breakdown       = build_risk_breakdown(findings)
    evidence_correlation = correlate_evidence(findings)
    duration_ms          = int((time.time() - start) * 1000)

    recommended_action = {
        "MALICIOUS":  "Do not interact with this email. Report to security team. Check if any links were clicked or attachments opened.",
        "SUSPICIOUS": "Exercise caution. Verify sender identity through alternative channels before responding or clicking any links.",
        "BENIGN":     "No immediate concerns. Standard email security practices apply.",
    }.get(verdict, "Exercise caution.")

    return {
        "verdict":              verdict,
        "score":                score,
        "mode":                 "email",
        "input":                email_text,
        "findings":             findings,
        "summary":              f"Email '{subject_str[:60]}' analyzed. Risk: {verdict} at {score}% confidence.",
        "risk_breakdown":       risk_breakdown,
        "evidence_correlation": evidence_correlation,
        "recommended_action":   recommended_action,
        "scan_id":              str(uuid.uuid4())[:8].upper(),
        "confidence":           70,
        "duration_ms":          duration_ms,
        "iocs":                 {"urls": urls, "emails": [], "domains": []},
    }
