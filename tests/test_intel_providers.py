"""Provider abstraction, YAML recipes, caching/rate limits, and the bounded pivot engine."""
import json
import os
import tempfile
import time
import unittest
from unittest import mock

from intel_helpers import FakeProvider, FakeResp, registry_of, reset_state

import requests
from intel.budget import CACHE, LIMITER, PivotLimits, RateLimiter, RequestBudget, TTLCache, load_limits
from intel.models import Graph, observable_id
from intel.pivot import pivot
from intel.providers import yaml_provider as yp
from intel.providers.legacy import AbuseIPDB, MalwareBazaar, ThreatFox, VirusTotal
from intel.providers.registry import CONFIG_DIR, get_registry, load_yaml_dir, run_step

PUB1, PUB2, PUB3, PUB4 = "8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222"


def seed(graph, typ, value):
    return graph.add(typ, value).id


def recipe(**over):
    doc = {"provider": {"name": "demo", "display": "Demo", "base_url": "https://internetdb.shodan.io", "authentication": {"type": "none"},
                        "endpoints": {"ipv4": {"path": "/{identifier}", "pivots": [{"relation": "resolves-to", "type": "domain", "source": "$.hostnames", "direction": "in"}],
                                               "extract": {"ports": "$.ports"}}}}}
    doc["provider"].update(over)
    return doc


class TestYamlRecipes(unittest.TestCase):
    def setUp(self):
        reset_state()

    def test_shipped_recipes_are_valid(self):
        providers, errors = load_yaml_dir(CONFIG_DIR)
        self.assertEqual(errors, {})
        self.assertTrue({"shodan_internetdb", "virustotal_relations", "otx_passive_dns"} <= {p.name for p in providers})

    def test_valid_minimal_recipe(self):
        self.assertEqual(yp.validate_recipe(recipe()), [])

    def test_malformed_recipes_rejected(self):
        bad = {
            "http not https": recipe(base_url="http://internetdb.shodan.io"),
            "ip host": recipe(base_url="https://169.254.169.254"),
            "host not allowed": recipe(base_url="https://evil.example.com"),
            "credentials in url": recipe(base_url="https://user:pw@internetdb.shodan.io"),
            "custom port": recipe(base_url="https://internetdb.shodan.io:8443"),
            "unknown key": recipe(surprise=True),
            "bad name": recipe(name="Bad Name!"),
            "literal secret": recipe(authentication={"type": "header", "header_name": "X-Key", "env": "SHODAN_API_KEY", "api_key": "abc123"}),
            "secret as env name": recipe(authentication={"type": "header", "header_name": "X-Key", "env": "sk-live-abc123"}),
            "no endpoints": recipe(endpoints={}),
            "bad rate": recipe(rate_per_min=-5),
            "bool timeout": recipe(timeout=True),
        }
        for label, doc in bad.items():
            self.assertTrue(yp.validate_recipe(doc), label)
        for path in ("/../etc/passwd", "//evil.com/{identifier}", "/x?y={identifier}", "http://evil/{identifier}", "/x/{identifier}/{other}", "no-slash/{identifier}"):
            doc = recipe(endpoints={"ipv4": {"path": path}})
            self.assertTrue(yp.validate_recipe(doc), path)
        for junk in (None, [], "x", {"provider": "x"}, {"provider": {}, "extra": 1}):
            self.assertTrue(yp.validate_recipe(junk))
        doc = recipe(endpoints={"ipv4": {"path": "/{identifier}", "method": "POST"}})
        self.assertTrue(yp.validate_recipe(doc))

    def test_malformed_files_fail_safe(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "broken.yaml"), "w").write("provider: [unclosed\n  - x: : :")
            open(os.path.join(d, "python.yaml"), "w").write("provider: !!python/object/apply:os.system ['echo pwned']\n")
            open(os.path.join(d, "huge.yaml"), "w").write("a: " + "x" * (yp.MAX_RECIPE_BYTES + 10))
            open(os.path.join(d, "good.yaml"), "w").write(open(os.path.join(CONFIG_DIR, "shodan_internetdb.yaml")).read())
            providers, errors = load_yaml_dir(d)
        self.assertEqual([p.name for p in providers], ["shodan_internetdb"])
        self.assertEqual(set(errors), {"broken.yaml", "python.yaml", "huge.yaml"})

    def test_registry_survives_bad_config_and_reports_it(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "x.yaml"), "w").write("not: a recipe")
            reg = get_registry(directory=d)
        self.assertIn("virustotal", reg.providers)           # legacy providers unaffected
        self.assertIn("x.yaml", reg.errors)

    def test_jsonpath_subset(self):
        data = {"a": {"b": [{"c": 1}, {"c": 2}]}, "l": ["x", "y"]}
        self.assertEqual(yp.jsonpath(data, "$.a.b[*].c"), [1, 2])
        self.assertEqual(yp.jsonpath(data, "$.l"), ["x", "y"])
        self.assertEqual(yp.jsonpath(data, "$.a.b[1].c"), [2])
        self.assertEqual(yp.jsonpath(data, "$.missing.x"), [])
        self.assertEqual(yp.jsonpath(data, "no-dollar"), [])
        self.assertEqual(yp.jsonpath(data, "$..a"), [])      # recursive descent intentionally unsupported


class TestYamlProviderRuntime(unittest.TestCase):
    def setUp(self):
        reset_state()
        self.p = yp.YamlProvider(recipe())

    def get(self, status=200, body=None, **kw):
        resp = FakeResp(status, json.dumps(body if body is not None else {}).encode())
        return mock.patch("requests.get", return_value=resp, **kw)

    def test_extract_and_pivots_validated(self):
        body = {"ports": [80, 443], "hostnames": ["good.example.com", "<script>alert(1)</script>", "also bad", "1.2.3.4"]}
        with self.get(body=body):
            res = self.p.query("ipv4", PUB1)
        self.assertTrue(res["available"])
        self.assertEqual(res["ports"], [80, 443])
        self.assertEqual([r[2] for r in res["relations"]], ["good.example.com"])   # hostile / mistyped values dropped

    def test_not_found_is_clear_not_error(self):
        with self.get(status=404):
            res = self.p.query("ipv4", PUB1)
        self.assertTrue(res["available"])
        self.assertFalse(res["flagged"])

    def test_http_errors_surface(self):
        for status, text in ((429, "rate limited"), (401, "API key"), (500, "HTTP 500")):
            with self.get(status=status):
                res = self.p.query("ipv4", PUB1)
            self.assertFalse(res["available"])
            self.assertIn(text, res["error"])

    def test_redirects_not_followed(self):
        with self.get(status=302) as g:
            res = self.p.query("ipv4", PUB1)
        self.assertIn("redirect", res["error"])
        self.assertFalse(g.call_args.kwargs["allow_redirects"])

    def test_oversized_and_invalid_json(self):
        with mock.patch("requests.get", return_value=FakeResp(200, b"x" * (yp.MAX_RESPONSE_BYTES + 5))):
            self.assertIn("too large", self.p.query("ipv4", PUB1)["error"])
        with mock.patch("requests.get", return_value=FakeResp(200, b"<html>not json")):
            self.assertIn("error", self.p.query("ipv4", PUB1))

    def test_network_failure_is_an_error_result(self):
        with mock.patch("requests.get", side_effect=requests.Timeout("slow")):
            res = self.p.query("ipv4", PUB1)
        self.assertFalse(res["available"])
        self.assertIn("Timeout", res["error"])

    def test_path_injection_identifier_is_rejected_before_any_request(self):
        """Path tricks are now stopped at the provider boundary (identifier must be a real ip/domain/url/hash)."""
        with self.get() as g:
            res = self.p.query("ipv4", "8.8.8.8/../../admin")
        self.assertEqual(res.get("skipped"), "invalid")
        g.assert_not_called()

    def test_unconfigured_key_and_secret_handling(self):
        doc = recipe(authentication={"type": "header", "header_name": "X-Api-Key", "env": "DEMO_PROVIDER_KEY"})
        p = yp.YamlProvider(doc)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("DEMO_PROVIDER_KEY", None)
            with self.get() as g:
                res = p.query("ipv4", PUB1)
            self.assertEqual((res["available"], "error" in res), (False, False))     # same contract as legacy: no key, no failure
            g.assert_not_called()
        with mock.patch.dict(os.environ, {"DEMO_PROVIDER_KEY": "s3cret"}):
            with self.get() as g:
                p.query("ipv4", PUB1)
            self.assertEqual(g.call_args.kwargs["headers"]["X-Api-Key"], "s3cret")
            self.assertNotIn("s3cret", json.dumps(p.status()))

    def test_unsupported_type_and_disabled(self):
        self.assertEqual(self.p.query("hash", "a" * 64)["skipped"], "unsupported")
        with mock.patch.dict(os.environ, {"PHISHYLENS_PROVIDERS_DISABLED": "demo"}):
            self.assertEqual(self.p.query("ipv4", PUB1)["skipped"], "disabled")


class TestLegacyAdapters(unittest.TestCase):
    def setUp(self):
        reset_state()

    def test_adapter_returns_underlying_result_unchanged(self):
        from utils import threat_intel as ti
        canned = {"source": "VirusTotal", "available": True, "flagged": True, "malicious_engines": 7, "total_engines": 95, "detail": "7/95"}
        with mock.patch.object(ti, "_vt_lookup_ip", return_value=canned) as m:
            res = VirusTotal().query("ipv4", PUB1)
        m.assert_called_once_with(PUB1)
        self.assertEqual(res, canned)

    def test_existing_provider_errors_pass_through(self):
        from utils import threat_intel as ti
        with mock.patch.object(ti, "_abuseipdb_lookup", return_value={"source": "AbuseIPDB", "available": False, "error": "HTTP 401; API key missing or invalid"}):
            res = AbuseIPDB().query("ipv4", PUB1)
        self.assertIn("401", res["error"])

    def test_provider_exception_never_escapes(self):
        from utils import threat_intel as ti
        with mock.patch.object(ti, "_abuseipdb_lookup", side_effect=RuntimeError("boom")):
            res = AbuseIPDB().query("ipv4", PUB1)
        self.assertFalse(res["available"])
        self.assertIn("RuntimeError", res["error"])

    def test_threatfox_relationship_extraction(self):
        rel = ThreatFox().extract_relationships("hash", "a" * 64, {"flagged": True, "malware": "Emotet"})
        self.assertEqual(rel, [("associated-with", "malware", "Emotet", "out")])
        self.assertEqual(MalwareBazaar().extract_relationships("hash", "a" * 64, {"flagged": False, "malware_name": "X"}), [])

    def test_configured_reflects_env(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("VIRUSTOTAL_API_KEY", None)
            self.assertFalse(VirusTotal().configured())
        with mock.patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "k"}):
            self.assertTrue(VirusTotal().configured())

    def test_all_existing_providers_registered(self):
        reg = get_registry(reload=True)
        for name in ("virustotal", "abuseipdb", "otx", "threatfox", "malwarebazaar", "rdap", "urlscan", "ipapi"):
            self.assertIn(name, reg.providers)
        self.assertFalse(reg.providers["urlscan"].pivot_safe)

    def test_status_never_contains_secrets(self):
        with mock.patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "SUPERSECRETVALUE"}):
            self.assertNotIn("SUPERSECRETVALUE", json.dumps(get_registry(reload=True).status()))


class TestCacheAndLimits(unittest.TestCase):
    def test_ttl_and_lru(self):
        c = TTLCache(max_items=2, ttl=60)
        c.set("a", 1); c.set("b", 2); c.get("a"); c.set("c", 3)
        self.assertIsNone(c.get("b"))                      # least recently used evicted
        self.assertEqual((c.get("a"), c.get("c")), (1, 3))
        c.set("t", 9, ttl=0.01); time.sleep(0.03)
        self.assertIsNone(c.get("t"))
        self.assertLessEqual(len(c), 2)

    def test_rate_limiter_blocks_and_refills(self):
        r = RateLimiter()
        self.assertTrue(r.try_acquire("p", 2)); self.assertTrue(r.try_acquire("p", 2))
        self.assertFalse(r.try_acquire("p", 2))
        self.assertFalse(r.try_acquire("zero", 0))
        self.assertTrue(r.try_acquire("other", 1))         # independent buckets

    def test_limits_are_clamped_and_bad_config_ignored(self):
        lim = load_limits(overrides={"max_depth": 99, "max_nodes": 10**6, "max_requests": -4, "max_seconds": "x", "workers": True})
        self.assertEqual(lim.max_depth, PivotLimits.HARD_MAX["max_depth"])
        self.assertEqual(lim.max_nodes, PivotLimits.HARD_MAX["max_nodes"])
        self.assertGreaterEqual(lim.max_requests, 1)
        self.assertEqual(lim.max_seconds, PivotLimits().max_seconds)      # junk ignored -> default
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
            f.write("pivot: [broken")
        try:
            self.assertEqual(load_limits(path=f.name).max_depth, 1)
        finally:
            os.unlink(f.name)
        d = PivotLimits()
        self.assertEqual((d.max_depth, d.max_nodes, d.max_requests), (1, 25, 20))   # conservative defaults


class TestRunStep(unittest.TestCase):
    def setUp(self):
        reset_state()
        self.budget = lambda n=10: RequestBudget(n, time.time() + 30)

    def test_cache_prevents_second_call(self):
        p = FakeProvider()
        b = self.budget()
        s1 = run_step(p, "ipv4", PUB1, b)
        s2 = run_step(p, "ipv4", PUB1, b)
        self.assertEqual((s1["status"], s2["status"], s2["cached"]), ("completed", "completed", True))
        self.assertEqual(len(p.calls), 1)
        self.assertEqual(b.used, 1)

    def test_budget_exhaustion_skips(self):
        p = FakeProvider()
        b = self.budget(1)
        run_step(p, "ipv4", PUB1, b)
        s = run_step(p, "ipv4", PUB2, b)
        self.assertEqual(s["status"], "skipped")
        self.assertIn("budget", s["reason"])
        self.assertEqual(len(p.calls), 1)

    def test_local_rate_limit_skips(self):
        p = FakeProvider(rate=1)
        b = self.budget()
        run_step(p, "ipv4", PUB1, b)
        s = run_step(p, "ipv4", PUB2, b)
        self.assertEqual(s["status"], "skipped")
        self.assertIn("rate limit", s["reason"])

    def test_timeout_is_failed_not_hung(self):
        p = FakeProvider(delay=0.6)
        p.timeout = 0.05
        t0 = time.time()
        s = run_step(p, "ipv4", PUB1, self.budget(), timeout=0.05)
        self.assertLess(time.time() - t0, 0.5)
        self.assertEqual(s["status"], "failed")
        self.assertIn("timed out", s["reason"])

    def test_provider_failure_recorded(self):
        p = FakeProvider(fail={("ipv4", PUB1): RuntimeError("down")})
        s = run_step(p, "ipv4", PUB1, self.budget())
        self.assertEqual(s["status"], "failed")
        self.assertIn("RuntimeError", s["reason"])

    def test_http_429_backs_off_via_cache(self):
        class P429(FakeProvider):
            def _lookup(self, typ, value):
                self.calls.append(value)
                return {"source": "X", "available": False, "error": "HTTP 429; rate limited"}
        p = P429()
        s1 = run_step(p, "ipv4", PUB1, self.budget())
        s2 = run_step(p, "ipv4", PUB1, self.budget())
        self.assertTrue(s1["rate_limited"])
        self.assertEqual((s1["status"], s2["status"], s2["cached"]), ("failed", "failed", True))
        self.assertEqual(len(p.calls), 1)                  # not hammered again during back-off

    def test_failures_are_not_cached_as_success(self):
        p = FakeProvider(fail={("ipv4", PUB1): RuntimeError("x")})
        run_step(p, "ipv4", PUB1, self.budget())
        p.fail = {}
        self.assertEqual(run_step(p, "ipv4", PUB1, self.budget())["status"], "completed")

    def test_unsafe_provider_requires_opt_in(self):
        p = FakeProvider(pivot_safe=False)
        self.assertEqual(run_step(p, "ipv4", PUB1, self.budget())["status"], "skipped")
        self.assertEqual(run_step(p, "ipv4", PUB1, self.budget(), allow_unsafe=True)["status"], "completed")

    def test_unconfigured_provider_skipped_with_reason(self):
        p = FakeProvider()
        p.configured = lambda: False
        s = run_step(p, "ipv4", PUB1, self.budget())
        self.assertEqual(s["status"], "skipped")
        self.assertIn("not configured", s["reason"])


class TestPivot(unittest.TestCase):
    def setUp(self):
        reset_state()

    def run_pivot(self, provider, start=("ipv4", PUB1), **lim):
        g = Graph()
        s = seed(g, *start)
        limits = PivotLimits(**{"max_depth": 1, "max_nodes": 25, "max_requests": 20, **lim})
        return g, pivot(g, [s], registry_of(provider), limits)

    def chain(self):
        # PUB1 <- a.com ; a.com -> PUB2 ; PUB2 <- b.com ; b.com -> PUB3
        return FakeProvider(graph={
            ("ipv4", PUB1): [("resolves-to", "domain", "a.com", "in")],
            ("domain", "a.com"): [("resolves-to", "ipv4", PUB2, "out")],
            ("ipv4", PUB2): [("resolves-to", "domain", "b.com", "in")],
            ("domain", "b.com"): [("resolves-to", "ipv4", PUB3, "out")],
        })

    def test_depth_limit(self):
        p = self.chain()
        g, out = self.run_pivot(p, max_depth=1)
        values = {n.value for n in g.nodes.values()}
        self.assertIn("a.com", values)
        self.assertIn(PUB2, values)                         # discovered while querying a.com (depth 1)
        self.assertNotIn("b.com", values)                   # depth 2 never queried
        self.assertNotIn(("ipv4", PUB2), p.calls)
        self.assertIn("max_depth", out["summary"]["truncated"])

    def test_depth_zero_queries_only_seed(self):
        p = self.chain()
        g, out = self.run_pivot(p, max_depth=0)
        self.assertEqual(p.calls, [("ipv4", PUB1)])

    def test_deeper_with_explicit_limit(self):
        p = self.chain()
        g, _ = self.run_pivot(p, max_depth=3)
        self.assertIn(PUB3, {n.value for n in g.nodes.values()})

    def test_cycle_and_duplicate_suppression(self):
        p = FakeProvider(graph={
            ("ipv4", PUB1): [("resolves-to", "domain", "a.com", "in"), ("resolves-to", "domain", "a.com", "in")],
            ("domain", "a.com"): [("resolves-to", "ipv4", PUB1, "out")],     # points back at the seed
        })
        g, out = self.run_pivot(p, max_depth=3)
        self.assertEqual(sorted(p.calls), [("domain", "a.com"), ("ipv4", PUB1)])   # each queried exactly once
        self.assertEqual(len(g.nodes), 2)
        self.assertEqual(len([e for e in g.edges.values()]), 1)

    def test_self_reference_does_not_loop(self):
        p = FakeProvider(graph={("ipv4", PUB1): [("related-to", "ipv4", PUB1, "out")]})
        g, _ = self.run_pivot(p, max_depth=3)
        self.assertEqual(len(p.calls), 1)

    def test_node_cap(self):
        many = [("resolves-to", "domain", f"d{i}.com", "in") for i in range(60)]
        p = FakeProvider(graph={("ipv4", PUB1): many})
        g, out = self.run_pivot(p, max_nodes=10)
        self.assertEqual(len(out["new_nodes"]), 10)
        self.assertIn("max_nodes", out["summary"]["truncated"])

    def test_request_cap_is_hard(self):
        many = [("resolves-to", "domain", f"d{i}.com", "in") for i in range(30)]
        p = FakeProvider(graph={("ipv4", PUB1): many})
        g, out = self.run_pivot(p, max_requests=5, max_depth=2, max_nodes=100)
        self.assertLessEqual(len(p.calls), 5)
        self.assertLessEqual(out["summary"]["requests_used"], 5)
        self.assertTrue(any(s["status"] == "skipped" for s in out["steps"]))

    def test_time_budget(self):
        many = [("resolves-to", "domain", f"d{i}.com", "in") for i in range(10)]
        p = FakeProvider(graph={("ipv4", PUB1): many}, delay=0.15)
        g = Graph(); s = seed(g, "ipv4", PUB1)
        out = pivot(g, [s], registry_of(p), PivotLimits(max_depth=3, max_seconds=1, per_call_timeout=2, workers=1, max_nodes=50, max_requests=50))
        self.assertLess(len(p.calls), 11)

    def test_private_ips_never_queried(self):
        for ip in ("10.0.0.5", "192.168.1.1", "127.0.0.1", "169.254.169.254"):
            p = FakeProvider()
            g, out = self.run_pivot(p, start=("ipv4", ip))
            self.assertEqual(p.calls, [], ip)
            self.assertEqual(out["steps"][0]["status"], "skipped")

    def test_provider_failure_does_not_stop_others(self):
        bad = FakeProvider("bad", fail={("ipv4", PUB1): RuntimeError("down")})
        good = FakeProvider("good", graph={("ipv4", PUB1): [("resolves-to", "domain", "a.com", "in")]})
        g = Graph(); s = seed(g, "ipv4", PUB1)
        out = pivot(g, [s], registry_of(bad, good), PivotLimits(max_depth=0))
        statuses = {x["provider"]: x["status"] for x in out["steps"]}
        self.assertEqual(statuses, {"bad": "failed", "good": "completed"})
        self.assertIn("a.com", {n.value for n in g.nodes.values()})
        self.assertEqual(out["summary"]["failed"], 1)

    def test_assertions_carry_provenance(self):
        p = FakeProvider(flagged={("ipv4", PUB1)}, graph={})
        g, out = self.run_pivot(p, max_depth=0)
        a = out["assertions"][0]
        self.assertEqual((a.source, a.stance, a.observed_kind), ("Fake", "supporting", "retrieved"))
        self.assertTrue(a.observed_at.endswith("Z"))
        self.assertEqual(a.first_seen, "")                  # provider gave none -> not invented

    def test_edge_direction_and_source(self):
        p = FakeProvider(graph={("ipv4", PUB1): [("resolves-to", "domain", "a.com", "in")]})
        g, _ = self.run_pivot(p, max_depth=0)
        e = list(g.edges.values())[0]
        self.assertEqual((g.nodes[e.src].value, e.rel, g.nodes[e.dst].value, e.source), ("a.com", "resolves-to", PUB1, "Fake"))

    def test_hostile_provider_values_cannot_inject_types(self):
        p = FakeProvider(graph={("ipv4", PUB1): [("related-to", "ipv4", "<script>", "out"), ("related-to", "artifact", "x", "out")]})
        g, _ = self.run_pivot(p, max_depth=0)
        self.assertEqual({(n.type, n.value) for n in g.nodes.values()}, {("ipv4", PUB1)})

    def test_unknown_seed_and_empty_registry(self):
        g = Graph()
        out = pivot(g, ["nope"], registry_of(), PivotLimits())
        self.assertEqual(out["steps"], [])

    def test_progress_callback_errors_are_ignored(self):
        p = FakeProvider()
        g = Graph(); s = seed(g, "ipv4", PUB1)
        pivot(g, [s], registry_of(p), PivotLimits(max_depth=0), progress=lambda step: 1 / 0)
        self.assertEqual(len(p.calls), 1)


if __name__ == "__main__":
    unittest.main()
