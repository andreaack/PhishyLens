"""Build an observable graph from a finished analyzer result using structured fields only."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from .models import Graph, classify_value, finding_id, HASH_LEN

MAX_PER_TYPE = 200   # hostile inputs can list thousands of IOCs
_EMAIL = re.compile(r"[\w.+%-]+@[\w.-]+\.[A-Za-z]{2,}")


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _add_url(g: Graph, url: str, role=None):
    u = g.add("url", url, role)
    h = _host(url)
    t = classify_value(h)
    if u and t in ("domain", "ipv4", "ipv6"):
        g.link(u, "has-host", g.add(t, h))
    return u


def extract_graph(result: dict) -> Graph:
    g = Graph()
    mode = result.get("mode", "")
    inp = str(result.get("input", ""))
    root = g.add("artifact", result.get("scan_id") or "scan", "analyzed artifact", mode=mode)

    iocs = result.get("iocs") or {}
    if mode == "url":
        g.link(root, "contains", _add_url(g, inp, "analyzed URL"))
    elif mode == "ip" and classify_value(inp) in ("ipv4", "ipv6"):
        g.link(root, "contains", g.add(classify_value(inp), inp, "analyzed IP"))
    elif mode == "hash" and classify_value(inp) == "hash":
        g.link(root, "contains", g.add("hash", inp, "analyzed hash", algo=HASH_LEN.get(len(inp))))

    for u in (iocs.get("urls") or [])[:MAX_PER_TYPE]:
        g.link(root, "contains", _add_url(g, str(u)))
    for d in (iocs.get("domains") or [])[:MAX_PER_TYPE]:
        if classify_value(str(d)) == "domain":
            g.link(root, "contains", g.add("domain", str(d)))
    for e in (iocs.get("emails") or [])[:MAX_PER_TYPE]:
        g.link(root, "contains", g.add("email", str(e)))
    for ip in (iocs.get("ips") or [])[:MAX_PER_TYPE]:
        t = classify_value(str(ip))
        if t in ("ipv4", "ipv6"):
            g.link(root, "contains", g.add(t, str(ip)))

    # redirects
    tr = result.get("redirect_trace") or {}
    for hop in (tr.get("chain") or [])[:20]:
        cur = _add_url(g, str(hop.get("url", "")), "redirect hop")
        loc = hop.get("location")
        if loc:
            g.link(cur, "redirects-to", _add_url(g, str(loc), "redirect hop"))

    # DNS / registration
    di = result.get("domain_info") or {}
    if classify_value(str(di.get("domain", ""))) == "domain":
        dn = g.add("domain", di["domain"], registrar=di.get("registrar"), registered=di.get("registered"))
        rip = str(di.get("resolved_ip", ""))
        t = classify_value(rip)
        if t in ("ipv4", "ipv6"):
            g.link(dn, "resolves-to", g.add(t, rip), source="dns")

    # email forensics
    fx = result.get("forensics") or {}
    hdr = fx.get("headers") or {}
    for fld, rel in (("From", "sent-from"), ("Reply-To", "reply-to")):
        for addr in _EMAIL.findall(str(hdr.get(fld) or ""))[:5]:
            em = g.add("email", addr, fld)
            g.link(root, rel, em)
            g.link(em, "has-host", g.add("domain", addr.split("@", 1)[1]))
    for a in (fx.get("attachments") or [])[:50]:
        if a.get("sha256"):
            h = g.add("hash", a["sha256"], f"attachment {a.get('filename', '')}", algo="sha256", filename=a.get("filename"))
            g.link(root, "contains", h)
    for ip in (fx.get("origin_ips") or [])[:20]:
        t = classify_value(str(ip))
        if t in ("ipv4", "ipv6"):
            g.link(root, "sent-from", g.add(t, str(ip), "origin"))

    # malware family reported by an intel source (never guessed)
    mf = result.get("malware_family") or {}
    if mf.get("name"):
        m = g.add("malware", mf["name"], source=mf.get("source"))
        t = classify_value(str(mf.get("indicator") or ""))
        if t:
            g.link(g.add(t, str(mf["indicator"])), "associated-with", m, source=str(mf.get("source") or "intel"))

    # ATT&CK techniques
    for t in ((result.get("mitre") or {}).get("techniques") or [])[:50]:
        if t.get("id"):
            g.link(root, "indicates", g.add("technique", t["id"], name=t.get("name")))

    # enrichment-listed observables
    enr = result.get("enrichment") or {}
    for key in ("ips", "hashes"):
        for item in (enr.get(key) or [])[:MAX_PER_TYPE]:
            val = (item.get("ip") or item.get("hash") or item.get("value")) if isinstance(item, dict) else item
            t = classify_value(str(val or ""))
            if val and t:
                g.add(t, str(val))
    return g


def finding_index(result: dict) -> list:
    """Stable IDs for findings (additive; original finding dicts are untouched)."""
    return [{"id": finding_id(f), "name": f.get("name"), "severity": f.get("severity")}
            for f in result.get("findings") or []]
