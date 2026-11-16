"""IntelligenceProvider interface. Providers are independently enable-able and never raise out of `query()`."""
from __future__ import annotations

import os
from typing import Iterable

from ..models import Assertion, now_iso

IP_TYPES = ("ipv4", "ipv6")
LOOKUP_TYPES = ("ipv4", "ipv6", "domain", "url", "hash")


def env_disabled() -> set:
    return {x.strip().lower() for x in os.getenv("PHISHYLENS_PROVIDERS_DISABLED", "").split(",") if x.strip()}


class IntelligenceProvider:
    """Subclass and implement `_lookup` (or override lookup_*). Return the shared result contract:
    {source, available, flagged, detail, [error], [pending]} plus optional `relations` for pivoting."""

    name = "provider"             # stable machine id
    display = "Provider"          # human label, also the legacy `source` string
    supports: tuple = ()          # observable types this provider can answer
    rate_per_min = 30
    timeout = 6.0
    pivot_safe = True             # False: lookup submits/stores the indicator remotely (e.g. urlscan) -> opt-in only
    purpose = ""
    _enabled = True

    # ---- state ----
    def enabled(self) -> bool:
        return self._enabled and self.name.lower() not in env_disabled()

    def configured(self) -> bool:
        """True when required credentials exist (keyless providers return True)."""
        return True

    def status(self) -> dict:
        return {"name": self.name, "display": self.display, "enabled": self.enabled(),
                "configured": self.configured(), "supports": list(self.supports), "purpose": self.purpose,
                "pivot_safe": self.pivot_safe, "rate_per_min": self.rate_per_min}

    # ---- lookups ----
    def lookup_ip(self, ip: str) -> dict:
        return self._lookup("ipv6" if ":" in ip else "ipv4", ip)

    def lookup_domain(self, domain: str) -> dict:
        return self._lookup("domain", domain)

    def lookup_url(self, url: str) -> dict:
        return self._lookup("url", url)

    def lookup_hash(self, h: str) -> dict:
        return self._lookup("hash", h)

    def _lookup(self, typ: str, value: str) -> dict:
        raise NotImplementedError

    def query(self, typ: str, value: str) -> dict:
        """Dispatch + never raise. Unsupported/disabled/unconfigured become explicit unavailable results."""
        base = {"source": self.display, "available": False, "flagged": False}
        if not self.enabled():
            return dict(base, skipped="disabled", detail="provider disabled")
        if typ not in self.supports:
            return dict(base, skipped="unsupported", detail=f"{self.display} does not support {typ}")
        from ..models import classify_value
        actual = classify_value(str(value))
        if not ((typ in IP_TYPES and actual in IP_TYPES) or actual == typ) or len(str(value)) > 2048:
            return dict(base, skipped="invalid", detail=f"not a valid {typ}; nothing was sent to {self.display}")
        try:
            fn = {"ipv4": self.lookup_ip, "ipv6": self.lookup_ip, "domain": self.lookup_domain,
                  "url": self.lookup_url, "hash": self.lookup_hash}[typ]
            res = fn(value)
            return res if isinstance(res, dict) else dict(base, error="provider returned a non-dict result")
        except Exception as e:                       # provider bugs must not break an investigation
            return dict(base, error=f"{type(e).__name__}: {str(e)[:120]}")

    # ---- relationships ----
    def extract_relationships(self, typ: str, value: str, result: dict) -> list:
        """Return [(relation, other_type, other_value, direction)] discovered in `result`.
        direction 'out': value --relation--> other; 'in': other --relation--> value."""
        return list(result.get("relations") or [])

    # ---- provenance ----
    def to_assertion(self, observable_id: str, result: dict, case: str = "") -> Assertion:
        stance, conf = self.stance(result)
        meta = {k: result[k] for k in ("malicious_engines", "total_engines", "pulse_count", "abuse_score",
                                       "malware", "threat_type", "tags", "strength") if k in result}
        return Assertion(observable=observable_id, source=self.display, stance=stance,
                         summary=str(result.get("detail") or result.get("error") or "")[:300],
                         confidence=conf, observed_at=now_iso(), observed_kind="retrieved", case=case,
                         first_seen=str(result.get("first_seen") or ""), last_seen=str(result.get("last_seen") or ""),
                         meta=meta)

    @staticmethod
    def stance(result: dict):
        """supporting = flagged malicious, contradicting = answered and clear, unavailable = no usable answer."""
        if not result.get("available") or result.get("pending") or result.get("error"):
            return "unavailable", ""
        if result.get("neutral"):                      # context only (registration data, geo): not a reputation vote
            return "neutral", ""
        if result.get("flagged"):
            strong = result.get("strength") == "strong" or int(result.get("malicious_engines", 0) or 0) >= 3
            return "supporting", "high" if strong else "low"
        return "contradicting", "medium"


def as_tuple_list(items: Iterable) -> list:
    return [tuple(x) for x in items]
