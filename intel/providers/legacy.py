"""Adapters that expose the existing utils.threat_intel functions through IntelligenceProvider.

Functions are resolved by name at call time (never captured), so the TTL cache/instrumentation wrappers and
test mocks that patch utils.threat_intel keep working. No existing provider behaviour changes.
"""
from __future__ import annotations

import os

from .base import IntelligenceProvider, IP_TYPES


def _ti():
    from utils import threat_intel
    return threat_intel


class LegacyProvider(IntelligenceProvider):
    env_key = ""

    def configured(self) -> bool:
        return (not self.env_key) or bool(os.getenv(self.env_key))

    def _call(self, fn_name: str, *args):
        return getattr(_ti(), fn_name)(*args)


class VirusTotal(LegacyProvider):
    name, display, env_key = "virustotal", "VirusTotal", "VIRUSTOTAL_API_KEY"
    supports = IP_TYPES + ("url", "hash", "domain")
    purpose = "multi-engine reputation"
    rate_per_min = 4                                   # free tier

    def _lookup(self, typ, value):
        if typ in IP_TYPES:
            return self._call("_vt_lookup_ip", value)
        if typ == "url":
            return self._call("_vt_lookup_url", value)
        if typ == "hash":
            return self._call("_vt_lookup_hash", value)
        return self._call("_vt_get", f"domains/{value}", "Domain not found in database")


class AbuseIPDB(LegacyProvider):
    name, display, env_key = "abuseipdb", "AbuseIPDB", "ABUSEIPDB_API_KEY"
    supports = IP_TYPES
    purpose = "IP abuse reputation"
    rate_per_min = 20

    def _lookup(self, typ, value):
        return self._call("_abuseipdb_lookup", value)


class OTX(LegacyProvider):
    name, display, env_key = "otx", "AlienVault OTX", "OTX_API_KEY"
    supports = IP_TYPES + ("url", "domain")
    purpose = "threat pulses"
    rate_per_min = 30

    def _lookup(self, typ, value):
        if typ in IP_TYPES:
            return self._call("_otx_lookup_ip", value)
        if typ == "url":
            return self._call("_otx_lookup_url", value)
        return self._call("_otx_get", f"domain/{value}")


class ThreatFox(LegacyProvider):
    name, display, env_key = "threatfox", "ThreatFox", "ABUSECH_API_KEY"
    supports = IP_TYPES + ("url", "hash", "domain")
    purpose = "IOC to malware associations"
    rate_per_min = 20

    def _lookup(self, typ, value):
        return self._call("_threatfox_lookup", value)

    def extract_relationships(self, typ, value, result):
        name = result.get("malware") or result.get("malware_name")
        return [("associated-with", "malware", str(name), "out")] if result.get("flagged") and name else []


class MalwareBazaar(LegacyProvider):
    name, display, env_key = "malwarebazaar", "MalwareBazaar", "ABUSECH_API_KEY"
    supports = ("hash",)
    purpose = "malware sample intelligence"
    rate_per_min = 20

    def _lookup(self, typ, value):
        return self._call("_malwarebazaar_lookup", value)

    def extract_relationships(self, typ, value, result):
        name = result.get("malware_name")
        return [("associated-with", "malware", str(name), "out")] if result.get("flagged") and name and name != "Unknown" else []


class URLScan(LegacyProvider):
    name, display, env_key = "urlscan", "urlscan.io", "URLSCAN_API_KEY"
    supports = ("url",)
    purpose = "web observations (submits the URL for a private scan)"
    pivot_safe = False                                  # submitting URLs during automated pivots is opt-in only
    rate_per_min = 10

    def _lookup(self, typ, value):
        return self._call("_urlscan_lookup", value)


class IPAPI(LegacyProvider):
    name, display = "ipapi", "ip-api.com"
    supports = IP_TYPES
    purpose = "geo / ASN / hosting flags (keyless, plain HTTP, free tier)"
    rate_per_min = 30

    def _lookup(self, typ, value):
        res = self._call("_ipapi_lookup", value)
        return dict(res, neutral=True) if isinstance(res, dict) else res      # hosting/proxy flags are context, not a verdict


class RDAP(LegacyProvider):
    name, display = "rdap", "RDAP"
    supports = ("domain",)
    purpose = "registration data and domain age"
    rate_per_min = 20

    def _lookup(self, typ, value):
        d = _ti().domain_rdap(value)
        if not d:
            return {"source": "RDAP", "available": False, "error": "no RDAP data"}
        age = d.get("age_days")
        det = f"Registered {d.get('registered', 'unknown')} ({age} days old)" if age is not None else "Registration date unknown"
        return {"source": "RDAP", "available": True, "flagged": False, "neutral": True, "detail": det,
                "registrar": d.get("registrar", ""), "first_seen": d.get("registered", ""), "age_days": age}


LEGACY_PROVIDERS = (VirusTotal, AbuseIPDB, OTX, ThreatFox, MalwareBazaar, URLScan, IPAPI, RDAP)
