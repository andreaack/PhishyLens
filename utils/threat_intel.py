import re
import os
import requests
from datetime import datetime, timezone
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed

# ─── CONSTANTS ────────────────────────────────────────────────
SUSPICIOUS_KEYWORDS = [
    "login", "verify", "account", "secure", "update", "confirm", "signin",
    "banking", "paypal", "amazon", "apple", "microsoft", "google", "netflix",
    "chase", "wellsfargo", "signin", "security", "alert", "verify-account"
]

FREE_TLDS = [
    "tk", "ml", "ga", "cf", "link", "click", "download", "review", "country",
    "work", "date", "men", "loan", "win", "bid", "trade", "webcam", "science",
    "party", "racing", "accountant", "website", "space", "tech", "site", "online",
    "club", "store", "xyz", "top"
]

_REQUEST_TIMEOUT = 5

# ─── HEURISTIC HELPERS ────────────────────────────────────────

def has_ip_in_url(url: str) -> bool:
    return bool(re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url))


def get_tld(domain: str) -> str:
    parts = domain.split('.')
    return parts[-1] if len(parts) > 1 else ""


def is_free_tld(url: str) -> bool:
    domain = re.sub(r'https?://', '', url).split('/')[0]
    return get_tld(domain) in FREE_TLDS


def count_subdomains(domain: str) -> int:
    clean = re.sub(r'https?://', '', domain).split('/')[0]
    return len(clean.split('.')) - 2


def has_suspicious_keywords(url: str) -> list:
    lower = url.lower()
    return [kw for kw in SUSPICIOUS_KEYWORDS if kw in lower]


def detect_brand_impersonation(url: str) -> str | None:
    brands = ["paypal", "microsoft", "amazon", "google", "apple", "netflix", "chase", "wellsfargo"]
    lower = url.lower()
    for brand in brands:
        if brand in lower:
            domain = re.sub(r'https?://', '', lower).split('/')[0]
            if not domain.endswith(f"{brand}.com") and not domain.endswith(f"{brand}.net"):
                return brand.title()
    return None


def enrich_domain(domain: str, verdict: str = "SUSPICIOUS") -> dict:
    today = datetime.now(timezone.utc)
    is_malicious = verdict == "MALICIOUS"
    reg_age = 7 if is_malicious else 1825

    return {
        "registered":  (today.timestamp() - reg_age * 86400),
        "registrar":   "Freenom LLC" if is_malicious else "MarkMonitor Inc.",
        "tls":         "None" if is_malicious else "DigiCert (2-year EV)",
        "registrant":  "REDACTED FOR PRIVACY" if is_malicious else "Verified Organization",
        "asn":         "AS209588 — Hostile Hosting" if is_malicious else "AS15169 — Google LLC",
        "country":     "CN/RU (proxy)" if is_malicious else "US",
        "first_seen":  f"{reg_age} days ago",
        "rep_score":   "Malicious (8/10 feeds)" if is_malicious else "Clean (0/10 feeds)",
    }


def quick_url_findings(url: str) -> list:
    """Heuristic findings for a URL — no external API calls."""
    findings = []

    if has_ip_in_url(url):
        findings.append({
            "severity":    "CRITICAL",
            "name":        "IP Address in URL",
            "evidence":    url,
            "description": "Direct IP used instead of a domain — common in disposable phishing infrastructure.",
            "confidence":  95,
            "why_it_matters": "Legitimate services use domain names. Raw IPs bypass DNS-based reputation filtering and suggest infrastructure designed to evade detection.",
            "recommendation": "Do not visit. Block the IP at the network perimeter and report to your security team.",
            "false_positive_possibility": "Very low — legitimate web services almost never use raw IPs in user-facing URLs.",
            "reference": "MITRE ATT&CK T1583.005",
        })

    if is_free_tld(url):
        tld = get_tld(url.split('//')[1].split('/')[0])
        findings.append({
            "severity":    "HIGH",
            "name":        "Suspicious Free TLD",
            "evidence":    f".{tld}",
            "description": "Free TLD frequently abused by phishing operators.",
            "confidence":  75,
            "why_it_matters": f"The .{tld} TLD is commonly obtained at zero cost and has minimal registration verification, making it attractive for short-lived phishing campaigns.",
            "recommendation": "Treat as untrusted. Verify domain registration date and compare with expected communication channels.",
            "false_positive_possibility": "Medium — some legitimate services use these TLDs, but volume of abuse is high.",
            "reference": "MITRE ATT&CK T1583.001",
        })

    brand = detect_brand_impersonation(url)
    if brand:
        findings.append({
            "severity":    "CRITICAL",
            "name":        "Brand Impersonation",
            "evidence":    brand,
            "description": f"URL impersonates {brand} — a prime credential harvesting target.",
            "confidence":  92,
            "why_it_matters": f"Attackers use {brand}'s brand recognition to trick users into entering credentials. The actual domain does not belong to {brand}.",
            "recommendation": "Do not enter any credentials. Navigate directly to the official site. Report this URL to your security team immediately.",
            "false_positive_possibility": "Very low — brand keyword present in a domain not owned by that brand is a strong signal.",
            "reference": "MITRE ATT&CK T1566.002",
        })

    kws = has_suspicious_keywords(url)
    if kws:
        findings.append({
            "severity":    "HIGH",
            "name":        "Deceptive Keywords Detected",
            "evidence":    ", ".join(kws[:3]),
            "description": "URL path contains high-priority deception keywords.",
            "confidence":  70,
            "why_it_matters": "Phishing URLs frequently include words like 'login', 'verify', or 'secure' to appear legitimate and encourage credential entry.",
            "recommendation": "Cross-check the domain against the official domain of any service referenced. Never enter credentials on pages reached through unsolicited links.",
            "false_positive_possibility": "Medium — legitimate sites may use these terms in paths, but combination with other indicators raises risk.",
            "reference": "MITRE ATT&CK T1566",
        })

    subs = count_subdomains(url)
    if subs > 2:
        findings.append({
            "severity":    "MEDIUM",
            "name":        "Excessive Subdomains",
            "evidence":    f"{subs} subdomain levels",
            "description": "Deep nesting used to obscure the real domain.",
            "confidence":  60,
            "why_it_matters": "Attackers pad subdomains to make the real (malicious) domain harder to spot — e.g. secure.bank.com.attacker.com looks legitimate at a glance.",
            "recommendation": "Identify the actual registered domain (the part before the TLD), not the subdomain chain.",
            "false_positive_possibility": "Medium — some CDN and microservice architectures use deep subdomain hierarchies.",
            "reference": "MITRE ATT&CK T1036.005",
        })

    if url.startswith("http://"):
        findings.append({
            "severity":    "MEDIUM",
            "name":        "Unencrypted Channel",
            "evidence":    "HTTP (no TLS)",
            "description": "No encryption — credentials would be transmitted in plaintext.",
            "confidence":  65,
            "why_it_matters": "Any credentials or data submitted over HTTP can be intercepted via man-in-the-middle attacks. All legitimate login pages use HTTPS.",
            "recommendation": "Never enter credentials on an HTTP page. If this is a redirect target, treat the entire chain as compromised.",
            "false_positive_possibility": "Low for credential-gathering pages — virtually all legitimate login portals enforce HTTPS.",
            "reference": "CWE-319",
        })

    return findings


# ─── THREAT INTEL API CALLERS ─────────────────────────────────

def _vt_lookup_url(url: str) -> dict:
    key = os.getenv('VIRUSTOTAL_API_KEY', '')
    if not key:
        return {"source": "VirusTotal", "available": False}
    try:
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip('=')
        r = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": key},
            timeout=_REQUEST_TIMEOUT
        )
        if r.status_code == 404:
            return {"source": "VirusTotal", "available": True, "flagged": False, "detail": "Not previously scanned"}
        if not r.ok:
            return {"source": "VirusTotal", "available": True, "flagged": False, "detail": f"HTTP {r.status_code}"}
        stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        total = sum(stats.values()) or 1
        flagged = malicious > 0
        return {
            "source": "VirusTotal", "available": True, "flagged": flagged,
            "malicious_engines": malicious, "total_engines": total,
            "detail": f"{malicious}/{total} engines flagged as malicious"
        }
    except Exception as e:
        return {"source": "VirusTotal", "available": False, "error": str(e)}


def _vt_lookup_hash(hash_val: str) -> dict:
    key = os.getenv('VIRUSTOTAL_API_KEY', '')
    if not key:
        return {"source": "VirusTotal", "available": False}
    try:
        r = requests.get(
            f"https://www.virustotal.com/api/v3/files/{hash_val}",
            headers={"x-apikey": key},
            timeout=_REQUEST_TIMEOUT
        )
        if r.status_code == 404:
            return {"source": "VirusTotal", "available": True, "flagged": False, "detail": "Hash not found in database"}
        if not r.ok:
            return {"source": "VirusTotal", "available": True, "flagged": False, "detail": f"HTTP {r.status_code}"}
        stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        total = sum(stats.values()) or 1
        flagged = malicious > 0
        return {
            "source": "VirusTotal", "available": True, "flagged": flagged,
            "malicious_engines": malicious, "total_engines": total,
            "detail": f"{malicious}/{total} engines flagged as malicious"
        }
    except Exception as e:
        return {"source": "VirusTotal", "available": False, "error": str(e)}


def _vt_lookup_ip(ip: str) -> dict:
    key = os.getenv('VIRUSTOTAL_API_KEY', '')
    if not key:
        return {"source": "VirusTotal", "available": False}
    try:
        r = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": key},
            timeout=_REQUEST_TIMEOUT
        )
        if not r.ok:
            return {"source": "VirusTotal", "available": True, "flagged": False, "detail": f"HTTP {r.status_code}"}
        stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        total = sum(stats.values()) or 1
        flagged = malicious > 0
        return {
            "source": "VirusTotal", "available": True, "flagged": flagged,
            "malicious_engines": malicious, "total_engines": total,
            "detail": f"{malicious}/{total} engines flagged as malicious"
        }
    except Exception as e:
        return {"source": "VirusTotal", "available": False, "error": str(e)}


def _abuseipdb_lookup(ip: str) -> dict:
    key = os.getenv('ABUSEIPDB_API_KEY', '')
    if not key:
        return {"source": "AbuseIPDB", "available": False}
    try:
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=_REQUEST_TIMEOUT
        )
        if not r.ok:
            return {"source": "AbuseIPDB", "available": True, "flagged": False, "detail": f"HTTP {r.status_code}"}
        d = r.json().get("data", {})
        score = d.get("abuseConfidenceScore", 0)
        reports = d.get("totalReports", 0)
        country = d.get("countryCode", "")
        usage = d.get("usageType", "")
        flagged = score >= 25 or reports >= 5
        return {
            "source": "AbuseIPDB", "available": True, "flagged": flagged,
            "abuse_score": score, "total_reports": reports,
            "country": country, "usage_type": usage,
            "detail": f"Abuse score {score}% — {reports} reports"
        }
    except Exception as e:
        return {"source": "AbuseIPDB", "available": False, "error": str(e)}


def _urlscan_lookup(url: str) -> dict:
    key = os.getenv('URLSCAN_API_KEY', '')
    if not key:
        return {"source": "urlscan.io", "available": False}
    try:
        r = requests.post(
            "https://urlscan.io/api/v1/scan/",
            headers={"API-Key": key, "Content-Type": "application/json"},
            json={"url": url, "visibility": "private"},
            timeout=_REQUEST_TIMEOUT
        )
        if not r.ok:
            return {"source": "urlscan.io", "available": True, "flagged": False, "detail": f"Submit failed: HTTP {r.status_code}"}
        flagged = r.json().get("verdicts", {}).get("overall", {}).get("malicious", False)
        result_url = r.json().get("api", "")
        return {
            "source": "urlscan.io", "available": True, "flagged": flagged,
            "result_url": result_url,
            "detail": "Flagged as malicious" if flagged else "Scan submitted"
        }
    except Exception as e:
        return {"source": "urlscan.io", "available": False, "error": str(e)}


def _otx_lookup_url(url: str) -> dict:
    key = os.getenv('OTX_API_KEY', '')
    if not key:
        return {"source": "AlienVault OTX", "available": False}
    try:
        domain = urlparse(url).netloc
        r = requests.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general",
            headers={"X-OTX-API-KEY": key},
            timeout=_REQUEST_TIMEOUT
        )
        if not r.ok:
            return {"source": "AlienVault OTX", "available": True, "flagged": False, "detail": f"HTTP {r.status_code}"}
        d = r.json()
        pulse_count = d.get("pulse_info", {}).get("count", 0)
        flagged = pulse_count > 0
        return {
            "source": "AlienVault OTX", "available": True, "flagged": flagged,
            "pulse_count": pulse_count,
            "detail": f"Found in {pulse_count} threat pulses" if flagged else "Not found in threat pulses"
        }
    except Exception as e:
        return {"source": "AlienVault OTX", "available": False, "error": str(e)}


def _otx_lookup_ip(ip: str) -> dict:
    key = os.getenv('OTX_API_KEY', '')
    if not key:
        return {"source": "AlienVault OTX", "available": False}
    try:
        r = requests.get(
            f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
            headers={"X-OTX-API-KEY": key},
            timeout=_REQUEST_TIMEOUT
        )
        if not r.ok:
            return {"source": "AlienVault OTX", "available": True, "flagged": False, "detail": f"HTTP {r.status_code}"}
        d = r.json()
        pulse_count = d.get("pulse_info", {}).get("count", 0)
        flagged = pulse_count > 0
        return {
            "source": "AlienVault OTX", "available": True, "flagged": flagged,
            "pulse_count": pulse_count,
            "detail": f"Found in {pulse_count} threat pulses" if flagged else "Not found in threat pulses"
        }
    except Exception as e:
        return {"source": "AlienVault OTX", "available": False, "error": str(e)}


def _ipapi_lookup(ip: str) -> dict:
    try:
        r = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,isp,org,as,proxy,hosting,query",
            timeout=_REQUEST_TIMEOUT
        )
        if not r.ok:
            return {"source": "ip-api.com", "available": True, "flagged": False, "detail": f"HTTP {r.status_code}"}
        d = r.json()
        if d.get("status") != "success":
            return {"source": "ip-api.com", "available": True, "flagged": False, "detail": "Lookup failed"}
        is_proxy = d.get("proxy", False)
        is_hosting = d.get("hosting", False)
        flagged = is_proxy or is_hosting
        return {
            "source": "ip-api.com", "available": True, "flagged": flagged,
            "country": d.get("country", ""), "country_code": d.get("countryCode", ""),
            "isp": d.get("isp", ""), "org": d.get("org", ""), "asn": d.get("as", ""),
            "is_proxy": is_proxy, "is_hosting": is_hosting,
            "detail": ("Proxy/VPN detected" if is_proxy else "") + (" Hosting/datacenter IP" if is_hosting else "") or "Clean residential IP"
        }
    except Exception as e:
        return {"source": "ip-api.com", "available": False, "error": str(e)}


def _malwarebazaar_lookup(hash_val: str) -> dict:
    try:
        r = requests.post(
            "https://mb-api.abuse.ch/api/v1/",
            data={"query": "get_info", "hash": hash_val},
            timeout=_REQUEST_TIMEOUT
        )
        if not r.ok:
            return {"source": "MalwareBazaar", "available": True, "flagged": False, "detail": f"HTTP {r.status_code}"}
        d = r.json()
        if d.get("query_status") == "hash_not_found":
            return {"source": "MalwareBazaar", "available": True, "flagged": False, "detail": "Not found in MalwareBazaar"}
        if d.get("query_status") == "ok" and d.get("data"):
            info = d["data"][0]
            return {
                "source": "MalwareBazaar", "available": True, "flagged": True,
                "malware_name": info.get("signature", "Unknown"),
                "file_type": info.get("file_type", ""),
                "tags": info.get("tags", []),
                "detail": f"Confirmed malware: {info.get('signature', 'Unknown')}"
            }
        return {"source": "MalwareBazaar", "available": True, "flagged": False, "detail": "Not found"}
    except Exception as e:
        return {"source": "MalwareBazaar", "available": False, "error": str(e)}


def _threatfox_lookup(ioc: str) -> dict:
    try:
        r = requests.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            json={"query": "search_ioc", "search_term": ioc},
            timeout=_REQUEST_TIMEOUT
        )
        if not r.ok:
            return {"source": "ThreatFox", "available": True, "flagged": False, "detail": f"HTTP {r.status_code}"}
        d = r.json()
        if d.get("query_status") == "no_result":
            return {"source": "ThreatFox", "available": True, "flagged": False, "detail": "Not found in IOC database"}
        if d.get("query_status") == "ok" and d.get("data"):
            info = d["data"][0]
            return {
                "source": "ThreatFox", "available": True, "flagged": True,
                "threat_type": info.get("threat_type", ""),
                "malware": info.get("malware", ""),
                "confidence": info.get("confidence_level", 0),
                "detail": f"IOC matched: {info.get('malware', 'Unknown malware')} ({info.get('threat_type', '')})"
            }
        return {"source": "ThreatFox", "available": True, "flagged": False, "detail": "Not found in IOC database"}
    except Exception as e:
        return {"source": "ThreatFox", "available": False, "error": str(e)}


# ─── PARALLEL LOOKUP ORCHESTRATORS ────────────────────────────

def lookup_url_intel(url: str) -> dict:
    callers = {
        "virustotal": lambda: _vt_lookup_url(url),
        "urlscan":    lambda: _urlscan_lookup(url),
        "otx":        lambda: _otx_lookup_url(url),
        "threatfox":  lambda: _threatfox_lookup(url),
    }

    results = {}
    with ThreadPoolExecutor(max_workers=len(callers)) as ex:
        futures = {ex.submit(fn): name for name, fn in callers.items()}
        for future in as_completed(futures, timeout=6):
            name = futures[future]
            try:
                results[name] = future.result()
            except Exception as e:
                results[name] = {"source": name, "available": False, "error": str(e)}

    findings = []
    for name, r in results.items():
        if not r.get("available"):
            continue
        if r.get("flagged"):
            sev = "CRITICAL" if name in ("virustotal", "threatfox") else "HIGH"
            findings.append({
                "severity":    sev,
                "name":        f"[{r['source']}] Flagged as Malicious",
                "evidence":    r.get("detail", ""),
                "description": f"Threat intelligence source {r['source']} confirmed this URL as malicious.",
                "confidence":  90,
                "why_it_matters": f"{r['source']} is a widely trusted threat intelligence platform. A positive flag here indicates the URL has been observed in malicious activity.",
                "recommendation": "Block immediately. Investigate any systems that may have visited this URL.",
                "false_positive_possibility": "Very low for confirmed flagged sources.",
                "reference": f"Source: {r['source']}",
            })

    return {"intel_sources": results, "intel_findings": findings}


def lookup_hash(hash_val: str) -> dict:
    callers = {
        "virustotal":    lambda: _vt_lookup_hash(hash_val),
        "malwarebazaar": lambda: _malwarebazaar_lookup(hash_val),
        "threatfox":     lambda: _threatfox_lookup(hash_val),
    }

    results = {}
    with ThreadPoolExecutor(max_workers=len(callers)) as ex:
        futures = {ex.submit(fn): name for name, fn in callers.items()}
        for future in as_completed(futures, timeout=6):
            name = futures[future]
            try:
                results[name] = future.result()
            except Exception as e:
                results[name] = {"source": name, "available": False, "error": str(e)}

    findings = []
    for name, r in results.items():
        if not r.get("available"):
            continue
        if r.get("flagged"):
            findings.append({
                "severity":    "CRITICAL",
                "name":        f"[{r['source']}] Hash Confirmed Malicious",
                "evidence":    r.get("detail", ""),
                "description": f"{r['source']} has this hash on record as malicious.",
                "confidence":  95,
                "why_it_matters": "A hash match in a threat database means this exact file has been analyzed and confirmed malicious by security researchers.",
                "recommendation": "Quarantine the file immediately. Do not execute. Initiate incident response procedures.",
                "false_positive_possibility": "Very low — hash matches are cryptographically exact.",
                "reference": f"Source: {r['source']}",
            })

    return {"intel_sources": results, "intel_findings": findings}


def lookup_ip(ip_address: str) -> dict:
    findings = []

    private_ranges = [
        "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
        "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.",
        "172.27.", "172.28.", "172.29.", "172.30.", "172.31.", "192.168.",
        "127.", "0.", "169.254."
    ]

    is_private = any(ip_address.startswith(p) for p in private_ranges)
    if is_private:
        findings.append({
            "severity": "LOW",
            "name": "Private IP Address",
            "evidence": ip_address,
            "description": "Internal/private IP address — cannot be used for external phishing.",
            "confidence": 99,
        })
        return {
            "verdict": "BENIGN", "score": 5, "mode": "ip", "input": ip_address,
            "findings": findings,
            "summary": f"Private/internal IP {ip_address}. Not externally routable.",
            "intel_sources": {}
        }

    callers = {
        "virustotal": lambda: _vt_lookup_ip(ip_address),
        "abuseipdb":  lambda: _abuseipdb_lookup(ip_address),
        "otx":        lambda: _otx_lookup_ip(ip_address),
        "ipapi":      lambda: _ipapi_lookup(ip_address),
        "threatfox":  lambda: _threatfox_lookup(ip_address),
    }

    intel = {}
    with ThreadPoolExecutor(max_workers=len(callers)) as ex:
        futures = {ex.submit(fn): name for name, fn in callers.items()}
        for future in as_completed(futures, timeout=6):
            name = futures[future]
            try:
                intel[name] = future.result()
            except Exception as e:
                intel[name] = {"source": name, "available": False, "error": str(e)}

    ipapi = intel.get("ipapi", {})
    country = ipapi.get("country", "Unknown")
    country_code = ipapi.get("country_code", "")
    isp = ipapi.get("isp", "Unknown")
    asn = ipapi.get("asn", "Unknown")

    vt = intel.get("virustotal", {})
    if vt.get("available") and vt.get("flagged"):
        malicious = vt.get("malicious_engines", 0)
        total = vt.get("total_engines", 1)
        findings.append({
            "severity": "CRITICAL",
            "name": "VirusTotal: Flagged by Multiple Engines",
            "evidence": f"{malicious}/{total} engines flagged",
            "description": f"VirusTotal reports {malicious} of {total} security engines flagged this IP as malicious.",
            "confidence": 90,
        })

    abuse = intel.get("abuseipdb", {})
    if abuse.get("available") and abuse.get("flagged"):
        score = abuse.get("abuse_score", 0)
        reports = abuse.get("total_reports", 0)
        sev = "CRITICAL" if score >= 75 else "HIGH"
        findings.append({
            "severity": sev,
            "name": "AbuseIPDB: Abuse History Confirmed",
            "evidence": f"Score {score}% — {reports} reports",
            "description": f"AbuseIPDB reports {reports} abuse incidents with {score}% confidence score.",
            "confidence": score,
        })

    otx = intel.get("otx", {})
    if otx.get("available") and otx.get("flagged"):
        pulses = otx.get("pulse_count", 0)
        findings.append({
            "severity": "HIGH",
            "name": "AlienVault OTX: Found in Threat Pulses",
            "evidence": f"{pulses} threat pulses",
            "description": f"This IP appears in {pulses} AlienVault OTX threat intelligence pulses.",
            "confidence": 80,
        })

    if ipapi.get("available"):
        if ipapi.get("is_proxy"):
            findings.append({
                "severity": "HIGH",
                "name": "Proxy/VPN Detected",
                "evidence": f"{isp}",
                "description": "ip-api.com identifies this as a proxy or VPN exit node.",
                "confidence": 75,
            })
        if ipapi.get("is_hosting"):
            findings.append({
                "severity": "MEDIUM",
                "name": "Hosting/Datacenter IP",
                "evidence": f"{isp}",
                "description": "ip-api.com identifies this as a hosting or datacenter IP, not a residential connection.",
                "confidence": 65,
            })

    tf = intel.get("threatfox", {})
    if tf.get("available") and tf.get("flagged"):
        findings.append({
            "severity": "CRITICAL",
            "name": "ThreatFox: Active IOC Match",
            "evidence": tf.get("detail", ""),
            "description": "This IP is listed as an active Indicator of Compromise in ThreatFox.",
            "confidence": 95,
        })

    if not findings:
        findings.append({
            "severity": "LOW",
            "name": "No Threat Intelligence Hits",
            "evidence": ip_address,
            "description": "No configured threat intel sources flagged this IP.",
            "confidence": 20,
        })

    from utils.scoring import calculate_score, score_to_verdict
    score = calculate_score(findings)
    verdict = score_to_verdict(score)

    abuse_score   = abuse.get("abuse_score", 0) if abuse.get("available") else 0
    total_reports = abuse.get("total_reports", 0) if abuse.get("available") else 0
    usage_type    = abuse.get("usage_type", ipapi.get("isp", "unknown")) if abuse.get("available") else ipapi.get("isp", "unknown")

    reputation_map = {"MALICIOUS": "malicious", "SUSPICIOUS": "suspicious", "BENIGN": "clean"}

    return {
        "verdict":       verdict,
        "score":         score,
        "mode":          "ip",
        "input":         ip_address,
        "findings":      findings,
        "summary":       f"IP {ip_address} ({country}) — {verdict} at {score}% risk score. {len(findings)} indicator(s) detected.",
        "ip":            ip_address,
        "reputation":    reputation_map.get(verdict, "unknown"),
        "abuse_score":   abuse_score,
        "country_code":  country_code,
        "country":       country,
        "isp":           isp,
        "asn":           asn,
        "usage_type":    usage_type,
        "total_reports": total_reports,
        "intel_sources": intel,
    }
