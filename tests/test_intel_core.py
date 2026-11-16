"""Intel layer: models, extraction, STIX, provenance verdicts, correlation, scoring adjustments, graph views."""
import copy
import unittest

from intel_helpers import PHISH_RESULT  # also sets env + sys.path

from intel.correlate import assess, correlate, signals_from_findings
from intel.extract import extract_graph
from intel.models import Assertion, Graph, classify_value, observable_id, normalize
from intel.service import attach_intel, build_intel, graph_from_dict, graph_view, summarize
from intel.stix import build_bundle, isolated_objects, validate_bundle
from intel.verdict import assertions_from_result, classify, history


class TestModels(unittest.TestCase):
    def test_ids_are_deterministic_and_normalized(self):
        self.assertEqual(observable_id("domain", "Example.COM."), observable_id("domain", "example.com"))
        self.assertEqual(observable_id("url", "HTTP://Example.com/a"), observable_id("url", "http://example.com/a"))
        self.assertNotEqual(observable_id("domain", "a.com"), observable_id("domain", "b.com"))

    def test_classify_value(self):
        self.assertEqual(classify_value("8.8.8.8"), "ipv4")
        self.assertEqual(classify_value("2001:db8::1"), "ipv6")
        self.assertEqual(classify_value("a" * 64), "hash")
        self.assertEqual(classify_value("a@b.com"), "email")
        self.assertEqual(classify_value("login.example.com"), "domain")
        self.assertIsNone(classify_value("not an observable <script>"))

    def test_graph_deduplicates_nodes_and_edges(self):
        g = Graph()
        a, b = g.add("domain", "x.com"), g.add("ipv4", "8.8.8.8")
        g.add("domain", "X.com")
        g.link(a, "resolves-to", b)
        g.link(a, "resolves-to", b)
        self.assertEqual((len(g.nodes), len(g.edges)), (2, 1))
        self.assertIsNone(g.add("bogus-type", "x"))
        self.assertIsNone(g.link(a, "related-to", a))   # no self loops


class TestExtract(unittest.TestCase):
    def test_url_result_relationships(self):
        g = extract_graph(PHISH_RESULT)
        rels = {(g.nodes[e.src].type, e.rel, g.nodes[e.dst].type) for e in g.edges.values()}
        self.assertIn(("url", "has-host", "domain"), rels)
        self.assertIn(("domain", "resolves-to", "ipv4"), rels)
        self.assertIn(("url", "redirects-to", "url"), rels)
        self.assertIn(("artifact", "indicates", "technique"), rels)

    def test_email_attachment_hash_and_senders(self):
        r = {"mode": "email", "input": "x", "scan_id": "e1", "iocs": {},
             "forensics": {"headers": {"From": "Bob <bob@evil.xyz>", "Reply-To": "c@other.top"},
                           "attachments": [{"filename": "a.pdf.exe", "sha256": "a" * 64}], "origin_ips": ["185.220.101.4"]}}
        g = extract_graph(r)
        types = {n.type for n in g.nodes.values()}
        self.assertTrue({"email", "hash", "ipv4", "domain"} <= types)
        self.assertIn("sent-from", {e.rel for e in g.edges.values()})

    def test_hostile_ioc_flood_is_capped(self):
        r = {"mode": "email", "input": "x", "scan_id": "f", "iocs": {"urls": [f"http://a{i}.com/" for i in range(5000)]}}
        self.assertLessEqual(len(extract_graph(r).nodes), 1 + 200 * 2)

    def test_garbage_fields_do_not_crash(self):
        g = extract_graph({"mode": "url", "input": None, "iocs": {"urls": [None, 5, "x"], "ips": ["999.1.1.1"]}, "redirect_trace": {"chain": [{}]}})
        self.assertIsInstance(g, Graph)


class TestStix(unittest.TestCase):
    def _bundle(self):
        g = extract_graph(PHISH_RESULT)
        a = assertions_from_result(PHISH_RESULT, g)
        return g, a, build_bundle(g, a, key="inv-1", created="2026-11-17T00:00:00.000Z",
                                  verdict={"verdict": "MALICIOUS", "score": 72})

    def test_bundle_is_valid_and_connected(self):
        g, a, b = self._bundle()
        self.assertEqual(validate_bundle(b), [])
        self.assertEqual(isolated_objects(b), [])
        types = {o["type"] for o in b["objects"]}
        for t in ("identity", "url", "domain-name", "ipv4-addr", "observed-data", "attack-pattern", "relationship", "indicator", "note", "report"):
            self.assertIn(t, types)

    def test_relationships_reference_existing_objects(self):
        _, _, b = self._bundle()
        ids = {o["id"] for o in b["objects"]}
        rels = [o for o in b["objects"] if o["type"] == "relationship"]
        self.assertTrue(rels)
        for r in rels:
            self.assertIn(r["source_ref"], ids)
            self.assertIn(r["target_ref"], ids)
        # STIX 2.1 models DNS resolution as an embedded ref on domain-name, not as a relationship object
        dn = [o for o in b["objects"] if o["type"] == "domain-name" and o.get("resolves_to_refs")]
        self.assertTrue(dn)
        for d in dn:
            for ref in d["resolves_to_refs"]:
                self.assertIn(ref, ids)
        for r in rels:
            self.assertNotEqual(r["relationship_type"], "resolves-to")

    def test_ids_are_deterministic(self):
        self.assertEqual(self._bundle()[2], self._bundle()[2])

    def test_attack_pattern_has_mitre_reference(self):
        ap = [o for o in self._bundle()[2]["objects"] if o["type"] == "attack-pattern"][0]
        self.assertEqual(ap["external_references"][0]["external_id"], "T1566.002")

    def test_disagreement_is_preserved_in_note(self):
        _, _, b = self._bundle()
        notes = " ".join(o["content"] for o in b["objects"] if o["type"] == "note")
        self.assertIn("sources disagree", notes)
        self.assertIn("AbuseIPDB: contradicting", notes)
        self.assertIn("Verdict: MALICIOUS", notes)

    def test_indicator_only_for_flagged(self):
        g = extract_graph(PHISH_RESULT)
        b = build_bundle(g, [], key="k")           # no assertions -> no indicators
        self.assertFalse([o for o in b["objects"] if o["type"] == "indicator"])

    def test_pattern_escapes_quotes(self):
        g = Graph()
        g.add("url", "http://x.com/a'b")
        from intel.models import observable_id as oid
        b = build_bundle(g, [Assertion(oid("url", "http://x.com/a'b"), "VT", "supporting", confidence="high")], key="q")
        ind = [o for o in b["objects"] if o["type"] == "indicator"][0]
        self.assertIn("a\\'b", ind["pattern"])
        self.assertEqual(validate_bundle(b), [])

    def test_malformed_bundles_are_rejected_not_crashing(self):
        _, _, good = self._bundle()
        cases = []
        bad = copy.deepcopy(good); bad["objects"][1]["id"] = "not-an-id"; cases.append(bad)
        bad = copy.deepcopy(good); bad["objects"][0]["spec_version"] = "2.0"; cases.append(bad)
        bad = copy.deepcopy(good); r = [o for o in bad["objects"] if o["type"] == "relationship"][0]; r["target_ref"] = "url--00000000-0000-4000-8000-000000000000"; cases.append(bad)
        bad = copy.deepcopy(good); del [o for o in bad["objects"] if o["type"] == "indicator"][0]["pattern"]; cases.append(bad)
        bad = copy.deepcopy(good); bad["objects"].append(bad["objects"][0]); cases.append(bad)
        bad = copy.deepcopy(good); bad["objects"][0]["created"] = "yesterday"; cases.append(bad)
        for c in cases:
            self.assertTrue(validate_bundle(c), "should be invalid")
        for junk in (None, [], "x", {"type": "bundle"}, {"type": "bundle", "id": "bundle--x", "objects": [1, None]}):
            self.assertTrue(validate_bundle(junk))


class TestVerdictAndProvenance(unittest.TestCase):
    def A(self, src, stance, conf=""):
        return Assertion("ipv4:1.1.1.1", src, stance, confidence=conf)

    def test_conflict_is_disputed_not_malicious(self):
        v = classify([self.A("VirusTotal", "supporting", "low"), self.A("AbuseIPDB", "contradicting", "medium"), self.A("OTX", "unavailable")])
        self.assertEqual(v["classification"], "disputed")
        self.assertTrue(v["conflict"])
        self.assertEqual(len(v["supporting"]), 1)
        self.assertEqual(len(v["contradicting"]), 1)
        self.assertEqual(len(v["unavailable"]), 1)

    def test_single_weak_source_is_not_malicious(self):
        self.assertEqual(classify([self.A("VirusTotal", "supporting", "low")])["classification"], "suspicious (single source)")

    def test_independent_agreement_is_likely_malicious(self):
        v = classify([self.A("VirusTotal", "supporting", "high"), self.A("AlienVault OTX", "supporting", "low")])
        self.assertEqual(v["classification"], "likely malicious")

    def test_abusech_sources_count_once(self):
        v = classify([self.A("ThreatFox", "supporting", "low"), self.A("MalwareBazaar", "supporting", "low")])
        self.assertEqual(v["independent_supporting"], 1)
        self.assertNotEqual(v["classification"], "likely malicious")

    def test_unknown_and_clear(self):
        self.assertEqual(classify([])["classification"], "unknown")
        self.assertEqual(classify([self.A("X", "unavailable")])["classification"], "unknown")
        self.assertEqual(classify([self.A("X", "contradicting")])["classification"], "no malicious indicators")

    def test_history_never_fabricates(self):
        h = history([self.A("X", "supporting")], related_cases=2)
        self.assertIsNone(h["first_seen"])
        self.assertIsNone(h["last_seen"])
        self.assertEqual((h["observation_count"], h["source_count"], h["related_case_count"]), (1, 1, 2))
        a = self.A("Y", "supporting"); a.first_seen, a.last_seen = "2026-01-02", "2026-03-04"
        h = history([a, self.A("X", "supporting")])
        self.assertEqual((h["first_seen"], h["last_seen"]), ("2026-01-02", "2026-03-04"))

    def test_assertions_from_result_keep_pending_as_unavailable(self):
        g = extract_graph(PHISH_RESULT)
        stances = {a.source: a.stance for a in assertions_from_result(PHISH_RESULT, g)}
        self.assertEqual(stances["VirusTotal"], "supporting")
        self.assertEqual(stances["AbuseIPDB"], "contradicting")
        self.assertEqual(stances["urlscan.io"], "unavailable")      # submit-only scan is never "clear"


class TestCorrelationAndScoring(unittest.TestCase):
    def test_signals(self):
        s = signals_from_findings(PHISH_RESULT["findings"])
        for k in ("newly_registered", "brand_impersonation", "credential_harvest", "malicious_reputation"):
            self.assertIn(k, s)

    def test_phishing_rule_explains_contributions(self):
        fired = {r["id"]: r for r in correlate(PHISH_RESULT)}
        r = fired["phishing-infrastructure"]
        roles = {c["role"] for c in r["contributions"]}
        self.assertTrue({"required", "corroboration", "contradiction"} <= roles)
        self.assertEqual(r["confidence"], "high")
        self.assertIn("credential-harvest", fired)
        txt = " ".join(c["text"] for c in r["contributions"])
        self.assertIn("VirusTotal", txt)
        self.assertIn("AbuseIPDB", txt)                 # contradicting evidence is shown, not hidden

    def test_ssh_compromise_rule(self):
        r = {"mode": "logs", "findings": [{"name": "SSH / Login Brute Force", "severity": "HIGH"},
                                          {"name": "Successful Login After Failures", "severity": "CRITICAL"},
                                          {"name": "PowerShell Download Cradle", "severity": "CRITICAL"}]}
        f = correlate(r)
        self.assertEqual(f[0]["id"], "possible-compromise")
        self.assertEqual(f[0]["confidence"], "high")
        self.assertIn("booster", {c["role"] for c in f[0]["contributions"]})

    def test_rule_does_not_fire_on_partial_evidence(self):
        r = {"mode": "logs", "findings": [{"name": "SSH / Login Brute Force", "severity": "HIGH"}]}
        self.assertEqual(correlate(r), [])

    def test_assessment_sums_exactly_and_does_not_mutate(self):
        r = copy.deepcopy(PHISH_RESULT)
        a = assess(r, correlate(r))
        self.assertTrue(a["sums_exactly"])
        self.assertEqual(a["base_score"], 72)
        self.assertEqual(r["score"], 72)
        self.assertEqual(a["adjusted_score"], 72 + sum(x["points"] for x in a["adjustments"]))
        self.assertIn("corroboration", {x["kind"] for x in a["adjustments"]})

    def test_conflicting_intel_lowers_confidence(self):
        r = copy.deepcopy(PHISH_RESULT)
        r["intel_sources"] = {"virustotal": {"source": "VirusTotal", "available": True, "flagged": True, "detail": "1/95"},
                              "abuseipdb": {"source": "AbuseIPDB", "available": True, "flagged": False},
                              "otx": {"source": "AlienVault OTX", "available": True, "flagged": False}}
        a = assess(r, [])
        self.assertIn("conflict", {x["kind"] for x in a["adjustments"]})
        self.assertLess(a["adjusted_score"], a["base_score"])

    def test_scores_clamped(self):
        r = copy.deepcopy(PHISH_RESULT); r["score"] = 97
        a = assess(r, correlate(r))
        self.assertLessEqual(a["adjusted_score"], 97)
        self.assertTrue(a["sums_exactly"])


class TestGraphViews(unittest.TestCase):
    def test_attach_intel_is_additive_and_safe(self):
        r = copy.deepcopy(PHISH_RESULT)
        before = {k: copy.deepcopy(v) for k, v in r.items()}
        attach_intel(r)
        self.assertIn("intel", r)
        for k, v in before.items():
            self.assertEqual(r[k], v)
        bad = {"mode": object()}                                  # even nonsense must not raise
        attach_intel(bad)
        self.assertIn("intel", bad)

    def test_view_caps_focuses_and_filters(self):
        g = Graph()
        hub = g.add("domain", "hub.com")
        for i in range(100):
            g.link(hub, "resolves-to", g.add("ipv4", f"8.8.{i // 250}.{i % 250 + 1}"))
        v = graph_view(g, {}, max_nodes=20)
        self.assertEqual(len(v["nodes"]), 20)
        self.assertEqual(v["hidden_nodes"], 81)
        self.assertIn(hub.id, {n["id"] for n in v["nodes"]})
        f = graph_view(g, {}, focus=hub.id, max_nodes=150)
        self.assertEqual(len(f["nodes"]), 101)
        self.assertEqual(len(graph_view(g, {}, types=["domain"])["nodes"]), 1)
        self.assertEqual(graph_view(g, {}, relations=["nope"])["edges"], [])

    def test_graph_from_untrusted_dict(self):
        g = graph_from_dict({"nodes": [{"type": "domain", "value": "a.com"}, {"type": "evil", "value": "x"}, "junk", None,
                                       {"type": "ipv4", "value": "8.8.8.8", "attrs": {"k": {"nested": 1}}}],
                             "edges": [{"src": "domain:a.com", "dst": "ipv4:8.8.8.8", "rel": "resolves-to"},
                                       {"src": "nope", "dst": "x", "rel": "y"}, 5]})
        self.assertEqual(len(g.nodes), 2)
        self.assertEqual(len(g.edges), 1)
        self.assertEqual(graph_from_dict(None).nodes, {})

    def test_summarize_attaches_history(self):
        g = extract_graph(PHISH_RESULT)
        s = summarize(g, assertions_from_result(PHISH_RESULT, g), {observable_id("url", PHISH_RESULT["input"]): 3})
        v = s[observable_id("url", PHISH_RESULT["input"])]
        self.assertEqual(v["history"]["related_case_count"], 3)
        self.assertEqual(v["history"]["source_count"], 4)


if __name__ == "__main__":
    unittest.main()
