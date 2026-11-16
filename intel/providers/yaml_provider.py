"""YAML-recipe provider: add a simple HTTP intelligence source without writing Python.

Security model (recipes are data, not code):
  * yaml.safe_load only, file size capped, unknown keys rejected;
  * HTTPS only, host must be in ALLOWED_HOSTS (+ optional `allowed_hosts` in config/intel.yaml, admin-controlled);
  * the only substitution is {identifier}, URL-quoted into the path or a query value;
  * secrets are referenced by environment-variable NAME only; literal secrets are rejected;
  * redirects are not followed, responses are size-capped, extracted pivot values are re-validated by type.
"""
from __future__ import annotations

import base64
import ipaddress
import os
import re
from urllib.parse import quote, urlsplit

import requests

from ..models import classify_value
from .base import IntelligenceProvider, LOOKUP_TYPES

ALLOWED_HOSTS = {"internetdb.shodan.io", "api.shodan.io", "www.virustotal.com", "otx.alienvault.com"}
MAX_RECIPE_BYTES = 32768
MAX_RESPONSE_BYTES = 1_000_000
MAX_PIVOTS_PER_RULE = 25
_ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
_NAME = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
_HEADER = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,40}$")

TOP_KEYS = {"enabled", "name", "display", "purpose", "base_url", "rate_per_min", "timeout", "pivot_safe",
            "authentication", "endpoints"}
AUTH_KEYS = {"type", "env", "header_name", "param_name"}
ENDPOINT_KEYS = {"method", "path", "query", "identifier_transform", "not_found_status", "flag_when",
                 "detail", "extract", "pivots", "neutral"}
PIVOT_KEYS = {"relation", "type", "source", "direction"}
TRANSFORMS = {"none", "base64url", "lower"}


def extra_allowed_hosts() -> set:
    try:
        import yaml
        p = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "config", "intel.yaml")
        if os.path.exists(p) and os.path.getsize(p) < 16384:
            with open(p, encoding="utf-8") as fh:
                return {str(h).lower() for h in ((yaml.safe_load(fh) or {}).get("allowed_hosts") or []) if isinstance(h, str)}
    except Exception:
        pass
    return set()


# ---- JSONPath subset: $.a.b  $.a[*].b  $.a[0]  (no filters, no recursion) ----
_TOKEN = re.compile(r"\.?([A-Za-z0-9_\-]+)|\[(\*|\d{1,3})\]")


def jsonpath(data, path: str) -> list:
    if not isinstance(path, str) or not path.startswith("$"):
        return []
    cur = [data]
    pos = 1
    while pos < len(path):
        m = _TOKEN.match(path, pos)
        if not m:
            return []
        pos = m.end()
        nxt = []
        for node in cur:
            if m.group(1) is not None:
                if isinstance(node, dict) and m.group(1) in node:
                    nxt.append(node[m.group(1)])
            elif m.group(2) == "*":
                if isinstance(node, list):
                    nxt.extend(node)
            elif isinstance(node, list) and int(m.group(2)) < len(node):
                nxt.append(node[int(m.group(2))])
        cur = nxt
    out = []
    for v in cur:
        out.extend(v if isinstance(v, list) else [v])
    return out


def validate_recipe(doc, allowed_hosts: set | None = None) -> list:
    """Return a list of error strings (empty = valid). Never raises."""
    errs: list = []
    hosts = (allowed_hosts if allowed_hosts is not None else ALLOWED_HOSTS | extra_allowed_hosts())
    if not isinstance(doc, dict) or set(doc) != {"provider"} or not isinstance(doc["provider"], dict):
        return ["recipe must be a mapping with a single top-level 'provider' key"]
    p = doc["provider"]
    for k in set(p) - TOP_KEYS:
        errs.append(f"unknown key: provider.{k}")
    if not isinstance(p.get("name"), str) or not _NAME.match(p.get("name", "")):
        errs.append("provider.name must match [a-z][a-z0-9_]{1,40}")
    if not isinstance(p.get("display", ""), str):
        errs.append("provider.display must be a string")
    base = p.get("base_url")
    try:
        u = urlsplit(base) if isinstance(base, str) else None
        host = (u.hostname or "").lower() if u else ""
        if not u or u.scheme != "https" or not host:
            errs.append("provider.base_url must be an https URL")
        elif u.username or u.password or (u.port not in (None, 443)):
            errs.append("provider.base_url must not contain credentials or a custom port")
        elif classify_value(host) in ("ipv4", "ipv6"):
            errs.append("provider.base_url must use a hostname, not an IP")
        elif host not in hosts:
            errs.append(f"provider.base_url host {host!r} is not in the allowed host list")
        elif u.query or u.fragment:
            errs.append("provider.base_url must not contain a query or fragment")
    except ValueError:
        errs.append("provider.base_url is malformed")
    for k, lo, hi in (("rate_per_min", 1, 600), ("timeout", 1, 15)):
        if k in p and (isinstance(p[k], bool) or not isinstance(p[k], (int, float)) or not lo <= p[k] <= hi):
            errs.append(f"provider.{k} must be a number between {lo} and {hi}")
    for k in ("enabled", "pivot_safe"):
        if k in p and not isinstance(p[k], bool):
            errs.append(f"provider.{k} must be true/false")
    a = p.get("authentication", {"type": "none"})
    if not isinstance(a, dict):
        errs.append("provider.authentication must be a mapping")
    else:
        for k in set(a) - AUTH_KEYS:
            errs.append(f"unknown key: provider.authentication.{k} (secrets must come from environment variables)")
        t = a.get("type", "none")
        if t not in ("none", "header", "query"):
            errs.append("authentication.type must be none, header or query")
        if t != "none":
            if not isinstance(a.get("env"), str) or not _ENV_NAME.match(a.get("env", "")):
                errs.append("authentication.env must be the NAME of an environment variable (UPPER_SNAKE_CASE)")
            if t == "header" and not _HEADER.match(str(a.get("header_name", ""))):
                errs.append("authentication.header_name is required for header auth")
            if t == "query" and not re.match(r"^[A-Za-z_][A-Za-z0-9_]{0,30}$", str(a.get("param_name", ""))):
                errs.append("authentication.param_name is required for query auth")
    eps = p.get("endpoints")
    if not isinstance(eps, dict) or not eps:
        errs.append("provider.endpoints must define at least one endpoint")
        return errs
    for typ, ep in eps.items():
        where = f"endpoints.{typ}"
        if typ not in LOOKUP_TYPES:
            errs.append(f"{where}: unsupported observable type (use one of {', '.join(LOOKUP_TYPES)})")
            continue
        if not isinstance(ep, dict):
            errs.append(f"{where} must be a mapping")
            continue
        for k in set(ep) - ENDPOINT_KEYS:
            errs.append(f"unknown key: {where}.{k}")
        if ep.get("method", "GET") != "GET":
            errs.append(f"{where}.method: only GET is supported")
        path = ep.get("path")
        if not isinstance(path, str) or not path.startswith("/") or "{identifier}" not in path and "{identifier}" not in str(ep.get("query", "")):
            errs.append(f"{where}.path must start with / and contain {{identifier}}")
        elif ".." in path or "://" in path or "//" in path or "\\" in path or "?" in path:
            errs.append(f"{where}.path contains unsafe characters")
        elif re.sub(r"\{identifier\}", "", path).count("{") or re.sub(r"\{identifier\}", "", path).count("}"):
            errs.append(f"{where}.path may only use the {{identifier}} placeholder")
        q = ep.get("query", {})
        if not isinstance(q, dict) or any(not isinstance(k, str) or not isinstance(v, (str, int)) for k, v in q.items()):
            errs.append(f"{where}.query must be a mapping of strings")
        if ep.get("identifier_transform", "none") not in TRANSFORMS:
            errs.append(f"{where}.identifier_transform must be one of {sorted(TRANSFORMS)}")
        nf = ep.get("not_found_status", [404])
        if not isinstance(nf, list) or any(isinstance(x, bool) or not isinstance(x, int) for x in nf):
            errs.append(f"{where}.not_found_status must be a list of integers")
        if "neutral" in ep and not isinstance(ep["neutral"], bool):
            errs.append(f"{where}.neutral must be true/false")
        fw = ep.get("flag_when")
        if fw is not None and not (isinstance(fw, dict) and set(fw) <= {"path", "non_empty", "gte"} and str(fw.get("path", "")).startswith("$")):
            errs.append(f"{where}.flag_when must be {{path: '$...', non_empty: true | gte: N}}")
        ex = ep.get("extract", {})
        if not isinstance(ex, dict) or any(not _NAME.match(str(k)) or not str(v).startswith("$") for k, v in ex.items()):
            errs.append(f"{where}.extract must map names to $.paths")
        for i, pv in enumerate(ep.get("pivots") or []):
            if not isinstance(pv, dict) or set(pv) - PIVOT_KEYS:
                errs.append(f"{where}.pivots[{i}] has unknown keys")
                continue
            if pv.get("type") not in ("ipv4", "ipv6", "domain", "url", "hash", "email", "malware", "vulnerability"):
                errs.append(f"{where}.pivots[{i}].type is not a valid observable type")
            if not str(pv.get("source", "")).startswith("$"):
                errs.append(f"{where}.pivots[{i}].source must be a $.path")
            if not re.match(r"^[a-z][a-z-]{1,30}$", str(pv.get("relation", ""))):
                errs.append(f"{where}.pivots[{i}].relation is required (e.g. resolves-to)")
            if pv.get("direction", "out") not in ("out", "in"):
                errs.append(f"{where}.pivots[{i}].direction must be out or in")
    return errs


def _read_capped(r) -> bytes:
    raw = getattr(r, "raw", None)
    if raw is not None and hasattr(raw, "read"):
        out = raw.read(MAX_RESPONSE_BYTES + 1, decode_content=True)
        if isinstance(out, (bytes, bytearray)):
            return bytes(out)
    c = getattr(r, "content", b"") or b""
    return bytes(c[:MAX_RESPONSE_BYTES + 1])


class YamlProvider(IntelligenceProvider):
    def __init__(self, doc: dict):
        p = doc["provider"]
        self._p = p
        self.name = p["name"]
        self.display = p.get("display") or p["name"]
        self.purpose = p.get("purpose", "")
        self._enabled = bool(p.get("enabled", True))
        self.pivot_safe = bool(p.get("pivot_safe", True))
        self.rate_per_min = int(p.get("rate_per_min", 30))
        self.timeout = float(p.get("timeout", 6))
        self.supports = tuple(p["endpoints"])
        self._auth = p.get("authentication") or {"type": "none"}
        self._base = p["base_url"].rstrip("/")

    def configured(self) -> bool:
        return self._auth.get("type", "none") == "none" or bool(os.getenv(self._auth.get("env", "")))

    def _lookup(self, typ, value):
        ep = self._p["endpoints"][typ]
        if not self.configured():
            return {"source": self.display, "available": False}          # no key: same contract as legacy providers
        ident = str(value)
        tr = ep.get("identifier_transform", "none")
        if tr == "base64url":
            ident = base64.urlsafe_b64encode(ident.encode()).decode().rstrip("=")
        elif tr == "lower":
            ident = ident.lower()
        path = ep["path"].replace("{identifier}", quote(ident, safe=""))
        params = {k: (str(v).replace("{identifier}", ident) if isinstance(v, str) else v) for k, v in (ep.get("query") or {}).items()}
        headers = {"Accept": "application/json"}
        a = self._auth
        if a.get("type") == "header":
            headers[a["header_name"]] = os.getenv(a["env"], "")
        elif a.get("type") == "query":
            params[a["param_name"]] = os.getenv(a["env"], "")
        try:
            r = requests.get(self._base + path, headers=headers, params=params, timeout=self.timeout,
                             allow_redirects=False, stream=True)
            body = _read_capped(r)
            r.close()
            if r.status_code in ep.get("not_found_status", [404]):
                return {"source": self.display, "available": True, "flagged": False, "detail": "No record"}
            if r.status_code in (301, 302, 303, 307, 308):
                return {"source": self.display, "available": False, "error": "unexpected redirect (not followed)"}
            if r.status_code != 200:
                msg = f"HTTP {r.status_code}" + ("; API key missing or invalid" if r.status_code in (401, 403) else "; rate limited" if r.status_code == 429 else "")
                return {"source": self.display, "available": False, "error": msg, "detail": msg}
            if len(body) > MAX_RESPONSE_BYTES:
                return {"source": self.display, "available": False, "error": "response too large"}
            import json
            data = json.loads(body.decode("utf-8", "replace"))
        except Exception as e:
            return {"source": self.display, "available": False, "error": f"{type(e).__name__}: {str(e)[:100]}"}

        res = {"source": self.display, "available": True, "flagged": False}
        if ep.get("neutral"):
            res["neutral"] = True                       # context/relations only: not a reputation vote
        for name, jp in (ep.get("extract") or {}).items():
            vals = jsonpath(data, jp)
            res[name] = vals[0] if len(vals) == 1 else vals[:50]
        fw = ep.get("flag_when")
        if fw:
            vals = jsonpath(data, fw["path"])
            if fw.get("non_empty"):
                res["flagged"] = any(v not in (None, "", [], {}) for v in vals)
            elif "gte" in fw:
                res["flagged"] = any(isinstance(v, (int, float)) and not isinstance(v, bool) and v >= fw["gte"] for v in vals)
        tpl = ep.get("detail")
        if tpl:
            res["detail"] = re.sub(r"\{(\w+)\}", lambda m: str(res.get(m.group(1), "n/a"))[:60], str(tpl))[:300]
        else:
            res["detail"] = "Record found"
        relations = []
        for pv in ep.get("pivots") or []:
            for v in jsonpath(data, pv["source"])[:MAX_PIVOTS_PER_RULE]:
                if isinstance(v, (str, int)) and self._valid_pivot(pv["type"], str(v)):
                    relations.append((pv["relation"], pv["type"], str(v), pv.get("direction", "out")))
        res["relations"] = relations
        return res

    @staticmethod
    def _valid_pivot(typ: str, value: str) -> bool:
        if len(value) > 2048:
            return False
        c = classify_value(value)
        if typ in ("ipv4", "ipv6"):
            return c == typ
        if typ == "malware" or typ == "vulnerability":
            return bool(re.fullmatch(r"[\w .:/+-]{2,80}", value))
        return c == typ
