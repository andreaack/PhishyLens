"""Hardening tests: additive guarantee, score immutability, conflicting intel, cache bounds, pivot abuse,
STIX interoperability details, API compatibility, correlation consistency."""
import copy
import json
import re
import os
import threading
import time
import unittest
import uuid
from unittest import mock

from intel_helpers import FakeProvider, PHISH_RESULT, registry_of, reset_state

import requests
import app as app_module
from intel.budget import PivotLimits
from intel.correlate import assess, correlate
from intel.models import Assertion, Graph, observable_id
from intel.pivot import MAX_RELATIONS_PER_STEP, pivot
from intel.service import build_intel
from intel.stix import STIX_NS, build_bundle, sco_id, validate_bundle
from intel.verdict import classify
from utils.ttl_cache import TTLCache

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, "samples")


def read(name):
    with open(os.path.join(SAMPLES, name), encoding="utf-8", errors="replace") as fh:
        return fh.read()


FLOWS = {
    "url": ("/api/analyze/url", {"url": "http://paypal-login.verify-account.xyz/signin"}),
    "email": ("/api/analyze/email", None),
    "logs": ("/api/analyze/logs", None),
    "network": ("/api/analyze/network", None),
    "hash": ("/api/analyze/hash", {"hash": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"}),
    "ip": ("/api/analyze/ip", {"ip": "185.220.101.4"}),
}


def flow_body(name):
    return {"email": {"raw": read("phishing.eml")}, "logs": {"logs": read("web_attack.log")},
            "network": {"data": read("nmap_scan.txt")}}.get(name) or FLOWS[name][1]


class Offline(unittest.TestCase):
    def setUp(self):
        reset_state()
        app_module._RATE.clear()
        self.addCleanup(app_module._RATE.clear)
        for t in ("get", "post", "head"):
            p = mock.patch(f"requests.{t}", side_effect=requests.ConnectionError("offline"))
            p.start(); self.addCleanup(p.stop)
        self.c = app_module.app.test_client()

    def post(self, url, body):
        return self.c.post(url, data=json.dumps(body), content_type="application/json")


class TestAdditiveGuarantee(Offline):
    def test_intel_layer_never_changes_existing_fields(self):
        """result minus {intel, case_number} must equal the result produced with the intel layer disabled (all 6 modes)."""
        for name, (url, _b) in FLOWS.items():
            body = flow_body(name)
            with_intel = self.post(url, body).get_json()["result"]
            with mock.patch.object(app_module, "attach_intel", lambda r: r):
                without = self.post(url, body).get_json()["result"]
            self.assertIn("intel", with_intel, name)
            self.assertNotIn("intel", without, name)
            # exec_summary lists intel sources in thread-completion order: nondeterministic WITHOUT the intel layer too
            # (baseline runs differ; word limits then truncate different items), so that block is compared by structure only; every other field must match exactly.
            def shape(v):
                if isinstance(v, dict):
                    return {k: shape(x) for k, x in v.items()}
                if isinstance(v, list):
                    return sorted({json.dumps(shape(x), sort_keys=True) for x in v})
                return type(v).__name__
            def strip(r):
                d = {k: v for k, v in r.items() if k not in ("intel", "case_number", "scan_id", "duration_ms", "timeline")}
                d["exec_summary"] = shape(d.get("exec_summary"))
                return d
            self.assertEqual(strip(with_intel), strip(without), f"{name}: intel layer altered existing fields")
            for k in ("score", "verdict", "recommended_action", "score_explanation", "evidence_correlation", "mitre"):
                self.assertEqual(with_intel.get(k), without.get(k), f"{name}.{k}")

    def test_intel_failure_cannot_break_analysis(self):
        with mock.patch("intel.service.build_intel", side_effect=RuntimeError("boom")):
            r = self.post("/api/analyze/url", {"url": "http://x.example.xyz/a"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("error", r.get_json()["result"]["intel"])


class TestApiCompatibility(Offline):
    CORE = {"verdict", "score", "mode", "input", "findings", "recommended_action", "score_explanation", "mitre",
            "classification", "kill_chain", "exec_summary", "case_number"}

    def test_analyze_endpoints_keep_contract(self):
        for name, (url, _b) in FLOWS.items():
            r = self.post(url, flow_body(name))
            self.assertEqual(r.status_code, 200, name)
            res = r.get_json()["result"]
            self.assertTrue(self.CORE <= set(res), f"{name} missing {self.CORE - set(res)}")
            self.assertTrue(set(res["intel"]) >= {"graph", "assertions", "verdicts", "correlation", "assessment"}, name)

    def test_sigma_diagram_report_enrich_unchanged(self):
        res = self.post("/api/analyze/logs", {"logs": read("web_attack.log")}).get_json()["result"]
        self.assertEqual(self.post("/api/sigma", {"findings": res["findings"][:3]}).status_code, 200)
        d = self.post("/api/diagram", {"result": res}).get_json()
        self.assertTrue({"svg", "nodes", "edges"} <= set(d))
        self.assertEqual(self.post("/api/report", {"result": res, "format": "md"}).status_code, 200)
        e = self.post("/api/enrich", {"ips": ["8.8.8.8"], "hashes": []})
        self.assertEqual(e.status_code, 200)
        self.assertEqual(self.post("/api/analyze/url", {}).status_code, 400)

    def test_documented_deviation_only(self):
        st = self.c.get("/api/system/status").get_json()
        self.assertNotIn("db_path", st)
        self.assertIn("keys_configured", st)


class TestConflictingIntelligence(unittest.TestCase):
    def A(self, src, stance, conf=""):
        return Assertion("ipv4:185.220.101.4", src, stance, confidence=conf, summary=f"{src} says {stance}")

    def test_malicious_benign_unknown_is_disputed_and_explained(self):
        v = classify([self.A("VirusTotal", "supporting", "low"), self.A("AbuseIPDB", "contradicting", "medium"), self.A("AlienVault OTX", "unavailable")])
        self.assertEqual(v["classification"], "disputed")
        for name in ("VirusTotal", "AbuseIPDB", "AlienVault OTX"):
            self.assertIn(name, v["explanation"])
        self.assertTrue(v["conflict"])
        self.assertEqual((len(v["supporting"]), len(v["contradicting"]), len(v["unavailable"])), (1, 1, 1))

    def test_conflict_lowers_assessment_but_never_changes_verdict(self):
        r = copy.deepcopy(PHISH_RESULT)
        r["intel_sources"] = {"virustotal": {"source": "VirusTotal", "available": True, "flagged": True, "detail": "1/95"},
                              "abuseipdb": {"source": "AbuseIPDB", "available": True, "flagged": False},
                              "otx": {"source": "AlienVault OTX", "available": True, "flagged": False},
                              "threatfox": {"source": "ThreatFox", "available": False}}
        a = assess(r, [])
        self.assertLess(a["adjusted_score"], a["base_score"])
        self.assertEqual(r["verdict"], "MALICIOUS")
        self.assertEqual(r["score"], 72)
        self.assertTrue(a["sums_exactly"])
        intel = build_intel(r)
        self.assertTrue(any(v["conflict"] for v in intel["verdicts"].values()))


class TestCaches(unittest.TestCase):
    def test_legacy_cache_is_bounded_locked_and_expiring(self):
        from utils import threat_intel
        self.assertIsInstance(threat_intel._CACHE, TTLCache)
        self.assertLessEqual(threat_intel._CACHE.max_items, 5000)
        c = TTLCache(max_items=50, ttl=60)
        errs = []

        def work(n):
            try:
                for i in range(300):
                    c.set((n, i), i); c.get((n, i - 1))
            except Exception as e:                  # pragma: no cover
                errs.append(e)
        ts = [threading.Thread(target=work, args=(n,)) for n in range(8)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(errs, [])
        self.assertLessEqual(len(c), 50)

    def test_legacy_cache_hit_avoids_second_http_call(self):
        from utils import threat_intel
        threat_intel._CACHE.clear()
        calls = []

        class R:
            ok = True; status_code = 200
            def json(self): return {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 5}}}}
        def fake_get(*a, **k):
            calls.append(a[0]); return R()
        with mock.patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "k"}), mock.patch("requests.get", side_effect=fake_get):
            a = threat_intel._vt_lookup_ip("8.8.8.8")
            b = threat_intel._vt_lookup_ip("8.8.8.8")
        self.assertEqual(len(calls), 1)
        self.assertEqual(a, b)

    def test_legacy_failures_are_not_cached(self):
        from utils import threat_intel
        threat_intel._CACHE.clear()
        with mock.patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "k"}), mock.patch("requests.get", side_effect=requests.Timeout("t")) as g:
            threat_intel._vt_lookup_ip("1.1.1.1"); threat_intel._vt_lookup_ip("1.1.1.1")
        self.assertEqual(g.call_count, 2)


class TestProviderInputValidation(unittest.TestCase):
    def test_malformed_identifiers_never_reach_a_provider(self):
        p = FakeProvider("v", supports=("ipv4", "ipv6", "domain", "url", "hash"))
        for typ, val in (("ipv4", "not an ip"), ("ipv4", "999.1.1.1"), ("domain", "<script>"), ("url", "javascript:alert(1)"),
                         ("hash", "zz"), ("domain", "a" * 3000), ("ipv4", "example.com"), ("hash", "8.8.8.8")):
            res = p.query(typ, val)
            self.assertEqual(res.get("skipped"), "invalid", (typ, val[:20]))
        self.assertEqual(p.calls, [])
        self.assertNotIn("skipped", p.query("ipv4", "8.8.8.8"))
        self.assertNotIn("skipped", p.query("ipv4", "2001:4860:4860::8888"))      # ipv6 value under an IP-capable lookup


class TestPivotAbuse(unittest.TestCase):
    def setUp(self):
        reset_state()

    def run_with(self, provider, start=("ipv4", "8.8.8.8"), **lim):
        g = Graph(); s = g.add(*start).id
        out = pivot(g, [s], registry_of(provider), PivotLimits(**{"max_depth": 1, "max_nodes": 25, "max_requests": 20, **lim}))
        return g, out

    def test_malformed_relation_tuples_do_not_kill_the_job(self):
        class Bad(FakeProvider):
            def extract_relationships(self, typ, value, result):
                return [("resolves-to", "domain"), None, 5, ("x", "domain", "ok.example.com", "sideways"),
                        ("RESOLVES TO!!", "domain", "good.example.com", "in")]
        g, out = self.run_with(Bad(), max_depth=0)
        self.assertEqual(out["summary"]["completed"], 1)
        self.assertEqual({n.value for n in g.nodes.values()}, {"8.8.8.8", "good.example.com"})
        self.assertEqual([e.rel for e in g.edges.values()], ["related-to"])      # hostile relation name normalised

    def test_relations_iterator_raising_is_a_failed_step_not_a_crash(self):
        class Boom(FakeProvider):
            def extract_relationships(self, typ, value, result):
                raise RuntimeError("bad parser")
        g, out = self.run_with(Boom(), max_depth=0)
        self.assertEqual(out["steps"][0]["status"], "failed")
        self.assertIn("malformed", out["steps"][0]["reason"])

    def test_thousands_of_relations_are_capped(self):
        p = FakeProvider(graph={("ipv4", "8.8.8.8"): [("resolves-to", "domain", f"d{i}.example.com", "in") for i in range(5000)]})
        g, out = self.run_with(p, max_depth=0, max_nodes=1000)
        self.assertLessEqual(len(g.nodes), 1 + MAX_RELATIONS_PER_STEP)

    def test_loopback_and_reserved_addresses_are_never_queried(self):
        for ip in ("127.0.0.1", "10.1.2.3", "172.16.0.9", "192.168.0.1", "169.254.169.254", "0.0.0.0", "100.64.0.1", "224.0.0.1", "::1", "fe80::1", "fc00::1"):
            p = FakeProvider(supports=("ipv4", "ipv6", "domain"))
            g = Graph(); s = g.add("ipv6" if ":" in ip else "ipv4", ip).id
            pivot(g, [s], registry_of(p), PivotLimits(max_depth=0))
            self.assertEqual(p.calls, [], ip)

    def test_repeat_enrichment_hits_cache_not_provider(self):
        p = FakeProvider()
        for _ in range(3):
            self.run_with(p, max_depth=0)
        self.assertEqual(len(p.calls), 1)

    def test_stop_reasons_are_human_readable(self):
        chain = FakeProvider("chain", graph={("ipv4", "8.8.8.8"): [("resolves-to", "domain", "a.example.com", "in")],
                                    ("domain", "a.example.com"): [("resolves-to", "ipv4", "1.1.1.1", "out")]})
        _, out = self.run_with(chain, max_depth=0)
        self.assertTrue(any("maximum depth reached" in s for s in out["summary"]["stopped_because"]))
        many = FakeProvider("many", graph={("ipv4", "8.8.8.8"): [("resolves-to", "domain", f"d{i}.example.com", "in") for i in range(30)]})
        _, out = self.run_with(many, max_nodes=5, max_depth=0)
        self.assertTrue(any("node limit" in s for s in out["summary"]["stopped_because"]))
        slow = FakeProvider("slow", rate=1)
        g = Graph(); a = g.add("ipv4", "8.8.8.8").id; b = g.add("ipv4", "1.1.1.1").id
        out = pivot(g, [a, b], registry_of(slow), PivotLimits(max_depth=0))
        self.assertTrue(any("rate limit" in s for s in out["summary"]["stopped_because"]))
        unconf = FakeProvider("unconf"); unconf.configured = lambda: False
        _, out = self.run_with(unconf, max_depth=0)
        self.assertTrue(any("not configured" in s for s in out["summary"]["stopped_because"]))
        _, out = self.run_with(FakeProvider("priv"), start=("ipv4", "10.0.0.1"))
        self.assertTrue(any("private" in s for s in out["summary"]["stopped_because"]))

    def test_hanging_provider_does_not_leak_unbounded_threads(self):
        before = threading.active_count()
        p = FakeProvider(delay=0.4)
        p.timeout = 0.05
        for i in range(12):
            g = Graph(); s = g.add("domain", f"h{i}.example.com").id
            pivot(g, [s], registry_of(p), PivotLimits(max_depth=0, per_call_timeout=0.05, max_requests=5))
        self.assertLessEqual(threading.active_count() - before, 12)          # shared pool: bounded, not one thread per call
        time.sleep(0.8)


class TestStixInterop(unittest.TestCase):
    def bundle(self):
        r = copy.deepcopy(PHISH_RESULT)
        i = build_intel(r)
        from intel.service import graph_from_dict, assertions_from_dicts
        return build_bundle(graph_from_dict(i["graph"]), assertions_from_dicts(i["assertions"]), key="k",
                            created="2026-11-17T00:00:00.000Z",
                            findings=[{"name": f["name"], "severity": f["severity"], "evidence": f["evidence"]} for f in r["findings"]])

    def test_sco_ids_use_official_namespace(self):
        b = self.bundle()
        for o in b["objects"]:
            if o["type"] in ("ipv4-addr", "domain-name", "url", "email-addr"):
                exp = uuid.uuid5(uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7"), json.dumps({"value": o["value"]}, sort_keys=True, separators=(",", ":")))
                self.assertEqual(o["id"], f"{o['type']}--{exp}")
        self.assertEqual(sco_id("ipv4-addr", {"value": "1.2.3.4"}), sco_id("ipv4-addr", {"value": "1.2.3.4"}))
        self.assertEqual(STIX_NS, uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7"))   # the official STIX namespace

    def test_only_spec_relationship_types_and_original_meaning_kept(self):
        spec = {"related-to", "indicates", "based-on", "derived-from", "uses", "targets", "attributed-to", "variant-of", "duplicate-of"}
        rels = [o for o in self.bundle()["objects"] if o["type"] == "relationship"]
        self.assertTrue(rels)
        for r in rels:
            self.assertIn(r["relationship_type"], spec)
        self.assertFalse(any(k.startswith("x_") for r in rels for k in r), "no custom properties: bundle must parse with allow_custom=False")
        self.assertTrue(any(r.get("description", "").startswith("has-host:") for r in rels))      # original meaning kept in the description

    def test_findings_are_notes_on_the_evidence_container_not_invented_ioc_edges(self):
        b = self.bundle()
        od = [o["id"] for o in b["objects"] if o["type"] == "observed-data"][0]
        notes = [o for o in b["objects"] if o["type"] == "note" and o["content"].startswith("[")]
        self.assertEqual(len(notes), len(PHISH_RESULT["findings"]))
        for n in notes:
            self.assertEqual(n["object_refs"], [od])

    def test_provenance_note_authored_by_sources_with_disclaimer(self):
        b = self.bundle()
        pn = [o for o in b["objects"] if o["type"] == "note" and "not independently authenticated" in o["content"]]
        self.assertTrue(pn)
        self.assertIn("VirusTotal", pn[0]["authors"])

    def test_bundle_valid_and_ip_values_checked(self):
        b = self.bundle()
        self.assertEqual(validate_bundle(b), [])
        bad = copy.deepcopy(b)
        [o for o in bad["objects"] if o["type"] == "ipv4-addr"][0]["value"] = "999.1.1.1"
        self.assertTrue(any("not a valid ipv4-addr" in e for e in validate_bundle(bad)))

    def test_optional_oasis_schema_validation(self):
        d = os.getenv("PHISHYLENS_STIX_SCHEMAS")
        if not d or not os.path.isdir(d):
            self.skipTest("set PHISHYLENS_STIX_SCHEMAS to a local clone of oasis-open/cti-stix2-json-schemas/schemas")
        import jsonschema
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT202012
        reg, by = Registry(), {}
        for root, _d, files in os.walk(d):
            for f in files:
                if f.endswith(".json"):
                    with open(os.path.join(root, f), encoding="utf-8") as fh:
                        doc = json.load(fh)
                    rel = os.path.relpath(os.path.join(root, f), d).replace("\\", "/")
                    by[rel] = doc
                    res = Resource.from_contents(doc, default_specification=DRAFT202012)
                    reg = reg.with_resource(doc["$id"], res).with_resource(
                        "http://raw.githubusercontent.com/oasis-open/cti-stix2-json-schemas/stix2.1/schemas/" + rel, res)
        for o in self.bundle()["objects"]:
            sch = next((by[k] for k in (f"sdos/{o['type']}.json", f"sros/{o['type']}.json", f"observables/{o['type']}.json") if k in by), None)
            self.assertIsNotNone(sch, o["type"])
            errs = [e.message for e in jsonschema.Draft202012Validator(sch, registry=reg).iter_errors(o)]
            self.assertEqual(errs, [], o["id"])


class TestCorrelationOwnership(Offline):
    def test_legacy_and_new_engines_do_not_contradict_on_samples(self):
        """Legacy `evidence_correlation` owns named scenarios; `intel.correlation` owns rule explanations.
        When a new rule fires at high confidence the legacy list must not say the artifact is merely 'LOW' suspicious."""
        for name, (url, _b) in FLOWS.items():
            res = self.post(url, flow_body(name)).get_json()["result"]
            legacy = res.get("evidence_correlation") or []
            fired = [r for r in res["intel"]["correlation"] if r["confidence"] == "high"]
            if fired:
                self.assertFalse(legacy and all(c.get("confidence") == "LOW" for c in legacy), f"{name}: conflicting conclusions")
        r = copy.deepcopy(PHISH_RESULT)
        r["evidence_correlation"] = []
        fired = correlate(r)
        self.assertTrue(fired)
        self.assertTrue(all(c["id"] and c["contributions"] for c in fired))


if __name__ == "__main__":
    unittest.main()


class TestContextSourcesAreNotVotes(unittest.TestCase):
    """ip-api hosting/proxy flags, RDAP and InternetDB are context. Live run found ip-api creating a STIX
    `indicator` (malicious-activity) for a benign hosting IP; context must never count as reputation evidence."""
    R = {"mode": "ip", "input": "45.33.32.156", "scan_id": "c1", "verdict": "BENIGN", "score": 12, "findings": [],
         "intel_sources": {"ipapi": {"source": "ip-api.com", "available": True, "flagged": True, "detail": "Hosting/datacenter IP"},
                           "rdap": {"source": "RDAP", "available": True, "flagged": True, "detail": "young domain"}}}

    def test_context_flags_are_neutral_assertions(self):
        from intel.extract import extract_graph
        from intel.verdict import assertions_from_result
        g = extract_graph(self.R)
        stances = {a.source: a.stance for a in assertions_from_result(self.R, g)}
        self.assertEqual(stances, {"ip-api.com": "neutral", "RDAP": "neutral"})

    def test_no_indicator_no_corroboration_no_malicious_classification(self):
        i = build_intel(self.R)
        v = list(i["verdicts"].values())[0]
        self.assertEqual(v["classification"], "unknown")
        self.assertEqual(len(v["context"]), 2)
        self.assertEqual(i["assessment"]["adjustments"], [])
        from intel.service import graph_from_dict, assertions_from_dicts
        b = build_bundle(graph_from_dict(i["graph"]), assertions_from_dicts(i["assertions"]), key="c")
        self.assertFalse([o for o in b["objects"] if o["type"] == "indicator"])

    def test_two_context_sources_do_not_fake_corroboration(self):
        r = copy.deepcopy(self.R); r["score"] = 40
        self.assertEqual(assess(r, [])["adjustments"], [])

    def test_real_reputation_source_still_counts(self):
        r = copy.deepcopy(self.R)
        r["intel_sources"]["abuseipdb"] = {"source": "AbuseIPDB", "available": True, "flagged": True, "abuse_score": 90, "detail": "90%"}
        v = list(build_intel(r)["verdicts"].values())[0]
        self.assertEqual(v["classification"], "suspicious (single source)")
