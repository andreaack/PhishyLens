"""STIX 2.1 mapping, bundle assembly and validation (hand-built; no stix2 dependency).

PhishyLens graph -> STIX:
  ipv4/ipv6/domain/url/email  -> ipv4-addr / ipv6-addr / domain-name / url / email-addr (SCOs)
  hash                        -> file (hashes: MD5 / SHA-1 / SHA-256)
  malware / vulnerability     -> malware / vulnerability (SDOs)
  technique (ATT&CK)          -> attack-pattern with mitre-attack external reference
  analyzed artifact           -> report + observed-data (the artifact is the evidence container, not an SCO)
  flagged observable          -> indicator (+ based-on observed-data, indicates malware when associated)
  provider assertions         -> note (provenance, incl. disagreement) referencing the observable
  edges between observables   -> relationship (SRO)
Root `contains` edges are expressed through observed-data.object_refs, so no isolated objects are produced.
"""
from __future__ import annotations

import re
import uuid

from .models import Graph, now_iso

NS = uuid.UUID("5b6f3a4e-9d2c-4d63-8a57-3f1c0f6e7b21")           # fixed namespace => deterministic IDs
PRODUCER = "PhishyLens"
SPEC = "2.1"
TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")
ID_RE = re.compile(r"^([a-z][a-z0-9-]+)--[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
REL_TYPE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
SCO_TYPES = {"ipv4-addr", "ipv6-addr", "domain-name", "url", "email-addr", "file"}
SRO_SDO_REQUIRED = {                                              # required properties per object type (STIX 2.1)
    "identity": {"name"}, "indicator": {"pattern", "pattern_type", "valid_from"},
    "observed-data": {"first_observed", "last_observed", "number_observed", "object_refs"},
    "malware": {"is_family"}, "vulnerability": {"name"}, "attack-pattern": {"name"},
    "relationship": {"relationship_type", "source_ref", "target_ref"},
    "note": {"content", "object_refs"}, "report": {"name", "published", "object_refs"},
    "ipv4-addr": {"value"}, "ipv6-addr": {"value"}, "domain-name": {"value"}, "url": {"value"},
    "email-addr": {"value"}, "file": set(),
}
SDO_COMMON = {"created", "modified"}
HASH_NAMES = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}
STANCE_CONF = {"high": 85, "medium": 60, "low": 40, "": 50}


STIX_NS = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")      # official namespace for deterministic SCO ids (STIX 2.1 s2.9)
# relationship types defined by STIX 2.1 for the object pairs we emit; anything else is exported as related-to
SPEC_RELS = {"related-to", "indicates", "based-on", "derived-from", "duplicate-of", "uses", "targets", "attributed-to", "variant-of"}


def sco_id(stix_type: str, props: dict) -> str:
    """UUIDv5 over the STIX namespace of the canonical JSON of the contributing properties (interoperable ids)."""
    import json as _json
    canon = _json.dumps(props, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"{stix_type}--{uuid.uuid5(STIX_NS, canon)}"


def _v4_shaped(namespace: uuid.UUID, name: str) -> uuid.UUID:
    """Deterministic UUID that is a *valid version-4 UUID* (version nibble 4, RFC 4122 variant).

    The official validator (and the spec's SHOULD) expects SDO/SRO/bundle ids to be UUIDv4. We still want re-exporting the
    same investigation to give the same ids, so the bytes are derived from a hash (not random) and then given v4 bits."""
    b = bytearray(uuid.uuid5(namespace, name).bytes)
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    return uuid.UUID(bytes=bytes(b))


def sid(stix_type: str, key: str) -> str:
    return f"{stix_type}--{_v4_shaped(NS, f'{stix_type}|{key}')}"


def _esc(v: str) -> str:
    return str(v).replace("\\", "\\\\").replace("'", "\\'")


def _sco(o, ts: str):
    t, v = o.type, o.value
    base = {"spec_version": SPEC}
    if t == "ipv4":
        return {**base, "type": "ipv4-addr", "id": sco_id("ipv4-addr", {"value": v}), "value": v}, f"[ipv4-addr:value = '{_esc(v)}']"
    if t == "ipv6":
        return {**base, "type": "ipv6-addr", "id": sco_id("ipv6-addr", {"value": v}), "value": v}, f"[ipv6-addr:value = '{_esc(v)}']"
    if t == "domain":
        return {**base, "type": "domain-name", "id": sco_id("domain-name", {"value": v}), "value": v}, f"[domain-name:value = '{_esc(v)}']"
    if t == "url":
        return {**base, "type": "url", "id": sco_id("url", {"value": v}), "value": v}, f"[url:value = '{_esc(v)}']"
    if t == "email":
        return {**base, "type": "email-addr", "id": sco_id("email-addr", {"value": v}), "value": v}, f"[email-addr:value = '{_esc(v)}']"
    if t == "hash":
        algo = HASH_NAMES.get(len(v))
        if not algo:
            return None, None
        contrib = {"hashes": {algo: v}}
        obj = {**base, "type": "file", "hashes": {algo: v}}
        if o.attrs.get("filename"):
            obj["name"] = str(o.attrs["filename"])[:255]
            contrib["name"] = obj["name"]
        obj["id"] = sco_id("file", contrib)
        return obj, f"[file:hashes.'{algo}' = '{_esc(v)}']"
    return None, None


def _sdo(stix_type: str, key: str, ts: str, **props):
    return {"type": stix_type, "spec_version": SPEC, "id": sid(stix_type, key), "created": ts, "modified": ts, **props}


def build_bundle(graph: Graph, assertions=(), techniques=None, name: str = "PhishyLens investigation",
                 key: str = "", created: str | None = None, verdict: dict | None = None, case: str = "",
                 findings=()) -> dict:
    """Return a STIX 2.1 bundle (dict). `key` makes IDs stable per investigation."""
    ts = created or now_iso()
    key = key or name
    ident = _sdo("identity", PRODUCER, ts, name=PRODUCER, identity_class="system")
    objs: list = [ident]
    by_node: dict = {}                    # observable id -> stix id
    indicator_of: dict = {}
    patterns: dict = {}
    root_ids = {n.id for n in graph.nodes.values() if n.type == "artifact"}

    by_type = {}
    for n in graph.nodes.values():
        if n.type in ("ipv4", "ipv6", "domain", "url", "email", "hash"):
            sco, pat = _sco(n, ts)
            if sco:
                objs.append(sco)
                by_node[n.id] = sco["id"]
                patterns[n.id] = pat
        elif n.type == "malware":
            o = _sdo("malware", n.value.lower(), ts, name=n.value[:200], is_family=True, created_by_ref=ident["id"])
            objs.append(o)
            by_node[n.id] = o["id"]
        elif n.type == "vulnerability":
            ext = [{"source_name": "cve", "external_id": n.value}] if re.match(r"^CVE-\d{4}-\d+$", n.value, re.I) else []
            o = _sdo("vulnerability", n.value.lower(), ts, name=n.value[:200], created_by_ref=ident["id"])
            if ext:
                o["external_references"] = ext
            objs.append(o)
            by_node[n.id] = o["id"]
        elif n.type == "technique":
            tinfo = (techniques or {}).get(n.value, {})
            ap = _sdo("attack-pattern", n.value, ts, name=str(tinfo.get("name") or n.attrs.get("name") or n.value)[:200],
                      created_by_ref=ident["id"],
                      external_references=[{"source_name": "mitre-attack", "external_id": n.value,
                                            "url": f"https://attack.mitre.org/techniques/{n.value.replace('.', '/')}/"}])
            objs.append(ap)
            by_node[n.id] = ap["id"]
        elif n.type == "threat-actor":
            o = _sdo("threat-actor", n.value.lower(), ts, name=n.value[:200], created_by_ref=ident["id"])
            objs.append(o)
            by_node[n.id] = o["id"]

    sco_ids = [by_node[i] for i in by_node if by_node[i].split("--")[0] in SCO_TYPES]
    # observed-data container for the evidence (only when there are observables to hold)
    od = None
    if sco_ids:
        od = _sdo("observed-data", key, ts, first_observed=ts, last_observed=ts, number_observed=1,
                  object_refs=sorted(set(sco_ids)), created_by_ref=ident["id"])
        objs.append(od)

    # provenance notes (kept per observable; disagreement is stated, not merged)
    amap: dict = {}
    for a in assertions:
        amap.setdefault(a.observable, []).append(a)
    flagged = {oid for oid, lst in amap.items() if any(a.stance == "supporting" for a in lst)}
    for oid, lst in amap.items():
        if oid not in by_node:
            continue
        lines = [f"{a.source}: {a.stance}" + (f" ({a.confidence} confidence)" if a.confidence else "") +
                 (f" - {a.summary}" if a.summary else "") + f" [retrieved {a.observed_at}]" for a in lst[:12]]
        stances = {a.stance for a in lst}
        if "supporting" in stances and "contradicting" in stances:
            lines.append("NOTE: sources disagree; no consensus verdict is implied.")
        lines.append("Statements are recorded as supplied to PhishyLens; they are not independently authenticated.")
        objs.append(_sdo("note", f"{key}|{oid}", ts, content="\n".join(lines)[:4000], object_refs=[by_node[oid]],
                         authors=sorted({a.source for a in lst})[:10], created_by_ref=ident["id"]))

    # indicators for observables with at least one supporting assertion
    mal_for: dict = {}
    for e in graph.edges.values():
        if e.rel == "associated-with" and e.dst in by_node and by_node[e.dst].startswith("malware--"):
            mal_for.setdefault(e.src, []).append(by_node[e.dst])
    for oid in sorted(flagged):
        if oid not in patterns:
            continue
        lst = [a for a in amap[oid] if a.stance == "supporting"]
        conf = max(STANCE_CONF.get(a.confidence, 50) for a in lst)
        ind = _sdo("indicator", f"{key}|{oid}", ts, name=f"Flagged by {len(lst)} source(s): {graph.nodes[oid].value[:80]}",
                   pattern=patterns[oid], pattern_type="stix", valid_from=ts, confidence=conf,
                   indicator_types=["malicious-activity"], created_by_ref=ident["id"],
                   description=("Reported by: " + ", ".join(sorted({a.source for a in lst})[:6]) + ". Reputation evidence only; "
                                "see the linked note for every source's statement, including contradicting ones.")[:500])
        objs.append(ind)
        indicator_of[oid] = ind["id"]
        if od:
            objs.append(_rel("based-on", ind["id"], od["id"], ts, key, ident["id"]))
        for mid in mal_for.get(oid, []):
            objs.append(_rel("indicates", ind["id"], mid, ts, key, ident["id"]))

    # relationships between observables (root edges are carried by observed-data.object_refs)
    seen = set()
    for e in graph.edges.values():
        if e.src in root_ids or e.src not in by_node or e.dst not in by_node:
            continue
        src_id, dst_id = by_node[e.src], by_node[e.dst]
        if e.rel == "resolves-to" and src_id.startswith("domain-name--") and dst_id.split("--")[0] in ("ipv4-addr", "ipv6-addr", "domain-name"):
            src = next(o for o in objs if o["id"] == src_id)          # STIX models DNS resolution as an embedded ref, not an SRO
            if dst_id not in src.setdefault("resolves_to_refs", []):
                src["resolves_to_refs"].append(dst_id)
            continue
        rt = e.rel if (e.rel in SPEC_RELS and REL_TYPE.match(e.rel)) else "related-to"
        k = (src_id, rt, dst_id, e.rel)
        if k in seen:
            continue
        seen.add(k)
        r = _rel(rt, src_id, dst_id, ts, key + "|" + e.rel, ident["id"])
        r["description"] = (f"{e.rel}: asserted by {e.source}" if rt != e.rel else f"Asserted by {e.source}")[:200]
        objs.append(r)

    if od:                                                       # ATT&CK techniques observed in the evidence
        for e in graph.edges.values():
            if e.src in root_ids and e.dst in by_node and by_node[e.dst].startswith("attack-pattern--"):
                objs.append(_rel("related-to", od["id"], by_node[e.dst], ts, key, ident["id"]))

    if od:                                                       # detector findings: attached to the evidence container only
        for i, f in enumerate(list(findings or [])[:50]):
            if isinstance(f, dict) and f.get("name"):
                txt = f"[{f.get('severity', '?')}] {f['name']}" + (f": {f['evidence']}" if f.get("evidence") else "")
                objs.append(_sdo("note", f"{key}|finding|{i}|{f['name']}", ts, content=txt[:2000], object_refs=[od["id"]],
                                 authors=[PRODUCER], created_by_ref=ident["id"]))

    if verdict:
        objs.append(_sdo("note", f"{key}|verdict", ts, content=(f"Verdict: {verdict.get('verdict', 'n/a')} "
                         f"(score {verdict.get('score', 'n/a')}). {verdict.get('summary', '')}")[:4000],
                         object_refs=[od["id"]] if od else [ident["id"]], authors=[PRODUCER], created_by_ref=ident["id"]))
    uniq = {}
    for o in objs:                                               # same relationship asserted twice (e.g. two scans) -> one object
        uniq.setdefault(o["id"], o)
    objs = list(uniq.values())
    report = _sdo("report", key, ts, name=name[:200] + (f" [{case}]" if case else ""), published=ts,
                  report_types=["threat-report"], object_refs=sorted({o["id"] for o in objs if o["type"] != "identity"}) or [ident["id"]],
                  created_by_ref=ident["id"])
    objs.append(report)
    return {"type": "bundle", "id": f"bundle--{_v4_shaped(NS, 'bundle|' + key)}", "objects": objs}


def _rel(rtype, src, dst, ts, key, ident):
    return _sdo("relationship", f"{key}|{src}|{rtype}|{dst}", ts, relationship_type=rtype, source_ref=src,
                target_ref=dst, created_by_ref=ident)


def validate_bundle(bundle) -> list:
    """Structural STIX 2.1 validation. Returns a list of error strings (empty = valid). Never raises."""
    errs: list = []
    try:
        if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
            return ["not a STIX bundle (type must be 'bundle')"]
        if not ID_RE.match(str(bundle.get("id", ""))) or not str(bundle["id"]).startswith("bundle--"):
            errs.append("bundle.id is not a valid bundle--UUID")
        objs = bundle.get("objects")
        if not isinstance(objs, list) or not objs:
            return errs + ["bundle.objects must be a non-empty list"]
        ids: dict = {}
        for i, o in enumerate(objs):
            if not isinstance(o, dict):
                errs.append(f"objects[{i}] is not an object")
                continue
            t, oid = o.get("type"), str(o.get("id", ""))
            m = ID_RE.match(oid)
            if not m or m.group(1) != t:
                errs.append(f"objects[{i}] id {oid!r} is not a valid '{t}--UUID'")
            if oid in ids:
                errs.append(f"duplicate id {oid}")
            ids[oid] = o
            if o.get("spec_version") != SPEC:
                errs.append(f"{oid}: spec_version must be '2.1'")
            if t not in SRO_SDO_REQUIRED:
                errs.append(f"{oid}: unsupported object type {t!r}")
                continue
            need = set(SRO_SDO_REQUIRED[t]) | (set() if t in SCO_TYPES else SDO_COMMON)
            for p in sorted(need - set(o)):
                errs.append(f"{oid}: missing required property '{p}'")
            for p in ("created", "modified", "valid_from", "first_observed", "last_observed", "published"):
                if p in o and not TS.match(str(o[p])):
                    errs.append(f"{oid}: {p} is not an RFC 3339 UTC timestamp")
            if t == "relationship" and not REL_TYPE.match(str(o.get("relationship_type", ""))):
                errs.append(f"{oid}: relationship_type must be lowercase-hyphenated")
            if t == "indicator" and o.get("pattern_type") == "stix" and not str(o.get("pattern", "")).startswith("["):
                errs.append(f"{oid}: STIX pattern must be bracketed")
            if t in ("ipv4-addr", "ipv6-addr") and isinstance(o.get("value"), str):
                import ipaddress as _ip
                try:
                    ok = _ip.ip_address(o["value"].split("/")[0]).version == (4 if t == "ipv4-addr" else 6)
                except ValueError:
                    ok = False
                if not ok:
                    errs.append(f"{oid}: value is not a valid {t}")
            if t == "file" and not (o.get("hashes") or o.get("name")):
                errs.append(f"{oid}: file needs hashes or name")
            if t in ("observed-data",) and (not isinstance(o.get("number_observed"), int) or o["number_observed"] < 1):
                errs.append(f"{oid}: number_observed must be an integer >= 1")
            if "confidence" in o and not (isinstance(o["confidence"], int) and 0 <= o["confidence"] <= 100):
                errs.append(f"{oid}: confidence must be an integer 0-100")
        for oid, o in ids.items():
            refs = []
            if o.get("type") == "relationship":
                refs = [o.get("source_ref"), o.get("target_ref")]
            refs += list(o.get("object_refs") or []) + list(o.get("resolves_to_refs") or [])
            if o.get("created_by_ref"):
                refs.append(o["created_by_ref"])
            for r in refs:
                if r not in ids:
                    errs.append(f"{oid}: dangling reference {r}")
    except Exception as e:                                       # malformed input must produce errors, not crashes
        errs.append(f"validation aborted: {type(e).__name__}")
    return errs


def isolated_objects(bundle: dict) -> list:
    """IDs of SCO/SDO objects (other than the producer identity) that nothing references: should be empty."""
    objs = bundle.get("objects", [])
    referenced = set()
    for o in objs:
        if o.get("type") == "report":                              # the report references everything by design
            continue
        referenced.update([o.get("source_ref"), o.get("target_ref"), o.get("created_by_ref")])
        referenced.update(o.get("object_refs") or [])
        referenced.update(o.get("resolves_to_refs") or [])
    return [o["id"] for o in objs if o["type"] not in ("identity", "report", "relationship", "note") and o["id"] not in referenced]
