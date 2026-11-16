"""Shared fakes for the intel-layer tests (offline, deterministic)."""
import io
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("DB_PATH", os.path.join(tempfile.gettempdir(), "phishylens_test.db"))
os.environ["PHISHYLENS_SKIP_DOTENV"] = "1"

from intel.budget import CACHE, LIMITER  # noqa: E402
from intel.providers.base import IntelligenceProvider  # noqa: E402
from intel.providers.registry import ProviderRegistry  # noqa: E402


def reset_state():
    CACHE.clear()
    LIMITER.reset()


class FakeProvider(IntelligenceProvider):
    """graph: {(type, value): [(relation, type, value, direction), ...]}"""

    def __init__(self, name="fake", graph=None, supports=("ipv4", "domain", "url", "hash"), flagged=None,
                 fail=None, delay=0.0, rate=600, pivot_safe=True):
        self.name, self.display = name, name.title()
        self.supports = tuple(supports)
        self.graph = graph or {}
        self.flagged = flagged or set()
        self.fail = fail or {}
        self.delay = delay
        self.rate_per_min = rate
        self.pivot_safe = pivot_safe
        self.calls = []

    def _lookup(self, typ, value):
        self.calls.append((typ, value))
        if self.delay:
            time.sleep(self.delay)
        if (typ, value) in self.fail:
            raise self.fail[(typ, value)]
        return {"source": self.display, "available": True, "flagged": (typ, value) in self.flagged,
                "detail": "fake", "relations": list(self.graph.get((typ, value), []))}


def registry_of(*providers):
    return ProviderRegistry(list(providers))


class FakeRaw:
    def __init__(self, body):
        self._b = io.BytesIO(body)

    def read(self, n=-1, decode_content=True):
        return self._b.read(n)


class FakeResp:
    def __init__(self, status=200, body=b"{}"):
        self.status_code = status
        self.raw = FakeRaw(body)
        self.content = body

    def close(self):
        pass


PHISH_RESULT = {
    "mode": "url", "input": "http://login.evil-bank.xyz/verify", "scan_id": "abc12345", "verdict": "MALICIOUS", "score": 72,
    "iocs": {"urls": ["http://login.evil-bank.xyz/verify"], "domains": ["login.evil-bank.xyz"], "ips": ["45.33.32.156"]},
    "domain_info": {"domain": "login.evil-bank.xyz", "resolved_ip": "45.33.32.156", "registrar": "X", "registered": "2026-11-10"},
    "redirect_trace": {"chain": [{"url": "http://bit.ly/x", "location": "http://login.evil-bank.xyz/verify"}], "final_url": "http://login.evil-bank.xyz/verify"},
    "findings": [
        {"severity": "HIGH", "name": "Newly Registered Domain", "evidence": "4 days", "confidence": 80},
        {"severity": "HIGH", "name": "Brand Impersonation", "evidence": "bank", "confidence": 80},
        {"severity": "MEDIUM", "name": "Deceptive Keywords Detected", "evidence": "verify", "confidence": 70},
        {"severity": "CRITICAL", "name": "[VirusTotal] Flagged as Malicious", "evidence": "7/95", "confidence": 90},
    ],
    "intel_sources": {
        "virustotal": {"source": "VirusTotal", "available": True, "flagged": True, "malicious_engines": 7, "total_engines": 95, "detail": "7/95"},
        "otx": {"source": "AlienVault OTX", "available": True, "flagged": True, "pulse_count": 3, "detail": "3 pulses"},
        "abuseipdb": {"source": "AbuseIPDB", "available": True, "flagged": False, "detail": "Abuse score 2%"},
        "urlscan": {"source": "urlscan.io", "available": True, "flagged": False, "pending": True, "detail": "submitted"},
    },
    "mitre": {"techniques": [{"id": "T1566.002", "name": "Spearphishing Link"}]},
}
