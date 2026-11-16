"""Normalized observable / relationship / assertion models (plain dataclasses, JSON-friendly)."""
from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field, asdict
from urllib.parse import urlsplit

# Extensible vocabularies: unknown relationship names are accepted (validators warn), not hardcoded per example.
OBSERVABLE_TYPES = ("ipv4", "ipv6", "domain", "url", "email", "hash", "artifact", "malware",
                    "threat-actor", "vulnerability", "technique")
RELATIONSHIPS = ("contains", "has-host", "resolves-to", "hosts", "has-hash", "associated-with",
                 "related-to", "redirects-to", "sent-from", "reply-to", "indicates", "uses", "targets")
HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")


def now_iso() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def normalize(typ: str, value: str) -> str:
    v = str(value or "").strip()
    if typ in ("domain", "email", "hash"):
        v = v.lower()
    if typ == "domain":
        v = v.rstrip(".")
    if typ == "url":
        try:
            p = urlsplit(v)
            if p.scheme and p.netloc:
                v = p._replace(scheme=p.scheme.lower(), netloc=p.netloc.lower()).geturl()
        except ValueError:
            pass
    return v[:2048]


def classify_value(value: str) -> str | None:
    """Best-effort type for a bare string; None when it is not a recognisable observable."""
    v = str(value or "").strip()
    if not v:
        return None
    try:
        ip = ipaddress.ip_address(v)
        return "ipv4" if ip.version == 4 else "ipv6"
    except ValueError:
        pass
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", v):
        return "hash"
    if re.match(r"^https?://", v, re.I):
        return "url"
    if re.fullmatch(r"[\w.+%-]+@[\w.-]+\.[A-Za-z]{2,}", v):
        return "email"
    if _DOMAIN.match(v.lower()):
        return "domain"
    return None


def observable_id(typ: str, value: str) -> str:
    """Deterministic, stable ID: type + normalized value (hashed prefix for URLs / long values)."""
    n = normalize(typ, value)
    if len(n) > 64 or typ == "url":
        n = hashlib.sha1(n.encode()).hexdigest()[:16]
    return f"{typ}:{n}"


def finding_id(f: dict) -> str:
    key = "|".join(str(f.get(k, "")) for k in ("name", "severity", "evidence"))
    return "F-" + hashlib.sha1(key.encode()).hexdigest()[:10]


@dataclass
class Observable:
    type: str
    value: str
    id: str = ""
    roles: list = field(default_factory=list)
    attrs: dict = field(default_factory=dict)

    def __post_init__(self):
        self.value = normalize(self.type, self.value)
        self.id = self.id or observable_id(self.type, self.value)

    def to_dict(self):
        return asdict(self)


@dataclass
class Relationship:
    src: str
    rel: str
    dst: str
    source: str = "phishylens"          # who asserted it (analyzer name or provider)
    observed_at: str = ""               # only when the source supplied a time
    confidence: int = 60
    id: str = ""

    def __post_init__(self):
        self.id = self.id or "rel:" + hashlib.sha1(f"{self.src}|{self.rel}|{self.dst}|{self.source}".encode()).hexdigest()[:14]

    def to_dict(self):
        return asdict(self)


@dataclass
class Assertion:
    """One provider's statement about one observable (provenance). Disagreement is preserved, never merged."""
    observable: str
    source: str
    stance: str                          # supporting | contradicting | unavailable | neutral
    summary: str = ""
    confidence: str = ""                 # low | medium | high | ""
    observed_at: str = ""                # retrieval time unless observed_kind == "provider"
    observed_kind: str = "retrieved"     # retrieved | provider
    first_seen: str = ""
    last_seen: str = ""
    case: str = ""
    meta: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


class Graph:
    """Observable + relationship container with de-duplication."""

    def __init__(self):
        self.nodes: dict = {}
        self.edges: dict = {}

    def add(self, typ, value, role=None, **attrs):
        if not value or typ not in OBSERVABLE_TYPES:
            return None
        o = Observable(typ, value, attrs=dict(attrs))
        cur = self.nodes.setdefault(o.id, o)
        if role and role not in cur.roles:
            cur.roles.append(role)
        for k, v in attrs.items():
            cur.attrs.setdefault(k, v)
        return cur

    def link(self, a, rel: str, b, **kw):
        if not a or not b or a.id == b.id:
            return None
        r = Relationship(a.id, rel, b.id, **kw)
        return self.edges.setdefault(r.id, r)

    def to_dict(self):
        return {"nodes": [n.to_dict() for n in self.nodes.values()],
                "edges": [e.to_dict() for e in self.edges.values()]}
