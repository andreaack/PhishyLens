"""HTTP-level tests for the additive intel/investigation endpoints + end-to-end workflow + failure scenarios."""
import json
import os
import unittest
from unittest import mock

from intel_helpers import FakeProvider, PHISH_RESULT, registry_of, reset_state

import requests
import app as app_module
from intel.stix import validate_bundle

PUB1 = "8.8.8.8"


class ApiCase(unittest.TestCase):
    def setUp(self):
        reset_state()
        app_module._RATE.clear()                       # keep this module's calls from eating other suites' per-minute budget
        self.addCleanup(app_module._RATE.clear)
        for t in ("get", "post", "head"):
            p = mock.patch(f"requests.{t}", side_effect=requests.ConnectionError("offline"))
            p.start(); self.addCleanup(p.stop)
        self.c = app_module.app.test_client()

    def post(self, url, body=None, **kw):
        return self.c.post(url, data=json.dumps(body if body is not None else {}), content_type="application/json", **kw)


class TestAnalyzeIntegration(ApiCase):
    EML = ("From: \"PayPal\" <support@paypa1-secure.xyz>\nReply-To: help@gmail-support.top\nX-Originating-IP: [185.220.101.4]\n"
           "Authentication-Results: mx; spf=fail; dkim=none; dmarc=fail\nSubject: URGENT\nContent-Type: text/plain\n\n"
           "Verify now http://evil.xyz/login")

    def test_existing_contract_unchanged_and_intel_attached(self):
        r = self.post("/api/analyze/email", {"raw": self.EML}).get_json()["result"]
        for k in ("verdict", "score", "findings", "score_explanation", "mitre", "case_number"):
            self.assertIn(k, r)
        intel = r["intel"]
        types = {n["type"] for n in intel["graph"]["nodes"]}
        self.assertTrue({"artifact", "email", "domain"} <= types)
        self.assertEqual(sum(c["points"] for c in r["score_explanation"]["contributions"]), r["score"])
        self.assertTrue(intel["assessment"]["sums_exactly"])

    def test_all_modes_get_intel_without_crashing(self):
        calls = [("/api/analyze/url", {"url": "http://login-paypal.evil.xyz/a"}), ("/api/analyze/ip", {"ip": PUB1}),
                 ("/api/analyze/hash", {"hash": "a" * 64}),
                 ("/api/analyze/logs", {"logs": '1.2.3.4 - - [10/Oct/2026:13:55:36 +0000] "GET /?id=1\' UNION SELECT 1-- HTTP/1.1" 200 5 "-" "sqlmap"'}),
                 ("/api/analyze/network", {"data": "Nmap scan report for 10.0.0.5\n22/tcp open ssh OpenSSH 7.2\n"})]
        for url, body in calls:
            resp = self.post(url, body)
            self.assertEqual(resp.status_code, 200, url)
            self.assertIn("intel", resp.get_json()["result"], url)

    def test_related_cases_found_across_analyses(self):
        self.post("/api/analyze/url", {"url": "http://repeat-ioc.evil.xyz/a"})
        r2 = self.post("/api/analyze/url", {"url": "http://repeat-ioc.evil.xyz/a"}).get_json()["result"]
        self.assertTrue(r2["intel"].get("related_cases"))
        hit = self.c.get("/api/cases/search?ioc=repeat-ioc.evil.xyz").get_json()["cases"]
        self.assertGreaterEqual(len(hit), 2)
        self.assertEqual(self.c.get("/api/cases/search?ioc=never-seen.example").get_json()["cases"], [])


class TestIntelEndpoints(ApiCase):
    def test_providers_endpoint_has_no_secrets(self):
        with mock.patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "TOPSECRET123"}):
            body = self.c.get("/api/intel/providers").get_data(as_text=True)
        self.assertNotIn("TOPSECRET123", body)
        d = json.loads(body)
        self.assertIn("shodan_internetdb", {p["name"] for p in d["providers"]})
        self.assertEqual(d["config_errors"], {})

    def test_graph_and_observable_detail(self):
        g = self.post("/api/intel/graph", {"result": PHISH_RESULT}).get_json()
        self.assertTrue(g["graph"]["nodes"])
        url_node = [n for n in g["graph"]["nodes"] if n["type"] == "url" and n["value"].startswith("http://login")][0]
        self.assertEqual(url_node["classification"], "likely malicious")
        d = self.post("/api/intel/observable", {"result": PHISH_RESULT, "id": url_node["id"]}).get_json()
        self.assertEqual(d["observable"]["value"], url_node["value"])
        self.assertTrue(d["relationships"])
        self.assertTrue(d["verdict"]["contradicting"] and d["verdict"]["supporting"])
        self.assertTrue(d["verdict"]["conflict"])                    # VT/OTX flag it, AbuseIPDB clear: preserved, visible
        self.assertEqual([a["action"] for a in d["pivot_actions"]], ["enrich", "pivot"])
        focus = self.post("/api/intel/graph", {"result": PHISH_RESULT, "focus": url_node["id"], "types": ["domain"]}).get_json()
        self.assertLessEqual(len(focus["graph"]["nodes"]), len(g["graph"]["nodes"]))

    def test_bad_input_is_400_or_404_never_500(self):
        for url, body in (("/api/intel/graph", {}), ("/api/intel/graph", {"result": "x"}), ("/api/intel/pivot", {"result": PHISH_RESULT}),
                          ("/api/intel/observable", {"result": PHISH_RESULT}), ("/api/investigation", {}),
                          ("/api/intel/graph", {"intel": {"graph": {"nodes": "x", "edges": 5}, "assertions": "y"}})):
            r = self.post(url, body)
            self.assertIn(r.status_code, (200, 400), (url, body))
        self.assertEqual(self.post("/api/intel/observable", {"result": PHISH_RESULT, "id": "nope"}).status_code, 404)
        self.assertEqual(self.c.get("/api/intel/pivot/doesnotexist").status_code, 404)
        r = self.c.post("/api/intel/graph", data="{broken", content_type="application/json")
        self.assertEqual(r.status_code, 400)

    def test_extremely_large_input_rejected_by_body_cap(self):
        big = json.dumps({"result": {"mode": "url", "input": "x" * (5 * 1024 * 1024)}})
        self.assertEqual(self.c.post("/api/intel/graph", data=big, content_type="application/json").status_code, 413)

    def _fake_registry(self):
        p = FakeProvider(flagged={("ipv4", "45.33.32.156")}, graph={("ipv4", "45.33.32.156"): [("resolves-to", "domain", "sibling.example.net", "in")]})
        return p, mock.patch.object(app_module, "get_registry", return_value=registry_of(p))

    def test_pivot_sync_adds_nodes_assertions_and_steps(self):
        from intel.models import observable_id
        p, patch = self._fake_registry()
        with patch:
            out = self.post("/api/intel/pivot", {"result": PHISH_RESULT, "seeds": [observable_id("ipv4", "45.33.32.156")], "wait": True,
                                                 "limits": {"max_depth": 0}}).get_json()
        self.assertIn("sibling.example.net", {n["value"] for n in out["graph"]["nodes"]})
        self.assertEqual(out["steps"][0]["status"], "completed")
        self.assertNotIn("result", out["steps"][0])                  # raw provider payloads are not echoed
        self.assertIn(observable_id("ipv4", "45.33.32.156"), out["verdicts"])
        self.assertEqual(out["summary"]["completed"], 1)

    def test_pivot_async_job_reports_progress(self):
        import time
        from intel.models import observable_id
        p, patch = self._fake_registry()
        with patch:
            r = self.post("/api/intel/pivot", {"result": PHISH_RESULT, "seeds": [observable_id("ipv4", "45.33.32.156")], "limits": {"max_depth": 0}})
            self.assertEqual(r.status_code, 202)
            jid = r.get_json()["job"]
            for _ in range(50):
                j = self.c.get(f"/api/intel/pivot/{jid}").get_json()
                if j["status"] != "running":
                    break
                time.sleep(0.05)
        self.assertEqual(j["status"], "done")
        self.assertEqual(j["steps"][0]["status"], "completed")
        self.assertIn("graph", j["result"])

    def test_pivot_clamps_hostile_limits(self):
        from intel.models import observable_id
        p, patch = self._fake_registry()
        with patch:
            out = self.post("/api/intel/pivot", {"result": PHISH_RESULT, "seeds": [observable_id("ipv4", "45.33.32.156")], "wait": True,
                                                 "limits": {"max_depth": 10**9, "max_requests": 10**9, "max_nodes": 10**9}}).get_json()
        self.assertLessEqual(out["summary"]["depth_limit"], 3)
        self.assertLessEqual(out["summary"]["max_requests"], 80)


class TestInvestigationWorkflow(ApiCase):
    def test_full_workflow_to_valid_stix(self):
        r = self.post("/api/analyze/url", {"url": "http://login-paypal-secure.evil.xyz/verify"}).get_json()["result"]
        inv = self.post("/api/investigation", {"result": r, "title": "PH test"}).get_json()["id"]
        self.assertTrue(inv.startswith("INV-"))
        self.assertEqual(self.post(f"/api/investigation/{inv}/notes", {"text": "<b>checked</b> with SOC"}).status_code, 201)
        self.assertEqual(self.post(f"/api/investigation/{inv}/verdict", {"verdict": "malicious", "rationale": "creds page"}).status_code, 200)
        self.assertEqual(self.post(f"/api/investigation/{inv}/verdict", {"verdict": "banana"}).status_code, 400)
        add = self.post(f"/api/investigation/{inv}/add", {"result": PHISH_RESULT}).get_json()
        self.assertGreater(add["nodes"], 3)
        got = self.c.get(f"/api/investigation/{inv}").get_json()
        self.assertEqual(got["notes"][0]["text"], "<b>checked</b> with SOC")    # stored verbatim; the UI must escape on render
        self.assertEqual(got["analyst_verdict"]["verdict"], "malicious")
        resp = self.c.get(f"/api/investigation/{inv}/stix")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("stix+json", resp.headers["Content-Type"])
        bundle = resp.get_json()
        self.assertEqual(validate_bundle(bundle), [])
        types = {o["type"] for o in bundle["objects"]}
        self.assertTrue({"url", "relationship", "report", "observed-data", "attack-pattern"} <= types)
        self.assertIn("Verdict: malicious", " ".join(o.get("content", "") for o in bundle["objects"] if o["type"] == "note"))

    def test_unknown_investigation_404(self):
        for path in ("/api/investigation/INV-NOPE", "/api/investigation/INV-NOPE/stix"):
            self.assertEqual(self.c.get(path).status_code, 404)
        self.assertEqual(self.post("/api/investigation/INV-NOPE/notes", {"text": "x"}).status_code, 404)

    def test_sql_injection_in_ids_is_inert(self):
        self.assertEqual(self.c.get("/api/investigation/x'%20OR%20'1'='1").status_code, 404)
        self.assertEqual(self.c.get("/api/cases/search?ioc=x'%20OR%201=1--").get_json()["cases"], [])

    def test_oversized_investigation_rejected(self):
        from intel import store
        with self.assertRaises(ValueError):
            store.create(None, "t", {"x": "y" * (store.MAX_BLOB + 1)})


class TestFailureScenarios(ApiCase):
    """API down, bad key, timeout, SSRF attempts and missing data must degrade visibly, not crash."""

    def test_provider_outage_and_bad_key_surface_in_pivot_steps(self):
        from intel.models import observable_id
        outage = FakeProvider("down", fail={("ipv4", "45.33.32.156"): requests.ConnectionError("API unavailable")})
        badkey = FakeProvider("badkey")
        badkey._lookup = lambda t, v: {"source": "BadKey", "available": False, "error": "HTTP 401; API key missing or invalid"}
        with mock.patch.object(app_module, "get_registry", return_value=registry_of(outage, badkey)):
            out = self.post("/api/intel/pivot", {"result": PHISH_RESULT, "seeds": [observable_id("ipv4", "45.33.32.156")], "wait": True,
                                                 "limits": {"max_depth": 0}}).get_json()
        by = {s["provider"]: s for s in out["steps"]}
        self.assertEqual(by["down"]["status"], "failed")
        self.assertIn("API unavailable", by["down"]["reason"])
        self.assertEqual(by["badkey"]["status"], "failed")
        self.assertIn("401", by["badkey"]["reason"])
        self.assertEqual(out["summary"]["failed"], 2)

    def test_ssrf_style_pivot_seeds_never_leave_the_box(self):
        from intel.models import observable_id
        spy = FakeProvider()
        g = {"nodes": [{"type": "ipv4", "value": "169.254.169.254"}, {"type": "ipv4", "value": "127.0.0.1"},
                       {"type": "url", "value": "http://169.254.169.254/latest/meta-data/"}], "edges": []}
        with mock.patch.object(app_module, "get_registry", return_value=registry_of(spy)):
            self.post("/api/intel/pivot", {"intel": {"graph": g, "assertions": []}, "wait": True, "limits": {"max_depth": 0},
                                           "seeds": [observable_id("ipv4", "169.254.169.254"), observable_id("ipv4", "127.0.0.1")]})
        self.assertEqual(spy.calls, [])

    def test_malicious_url_with_missing_enrichment_data(self):
        r = self.post("/api/analyze/url", {"url": "http://192.168.0.1/admin?x=<script>alert(1)</script>"})
        self.assertEqual(r.status_code, 200)
        res = r.get_json()["result"]
        self.assertIn("intel", res)
        self.assertIsInstance(res["intel"]["verdicts"], dict)

    def test_duplicate_iocs_collapse(self):
        r = dict(PHISH_RESULT, iocs={"urls": [PHISH_RESULT["input"]] * 50, "domains": ["LOGIN.evil-bank.xyz"] * 50, "ips": ["45.33.32.156"] * 50})
        g = self.post("/api/intel/graph", {"result": r}).get_json()["graph"]
        self.assertEqual(len([n for n in g["nodes"] if n["value"] == "login.evil-bank.xyz"]), 1)

    def test_status_endpoint_no_longer_leaks_db_path(self):
        self.assertNotIn("db_path", self.c.get("/api/system/status").get_json())

    def test_forwarded_header_ignored_without_trusted_proxy(self):
        with app_module.app.test_request_context("/", headers={"X-Forwarded-For": "6.6.6.6"}, environ_base={"REMOTE_ADDR": "9.9.9.9"}):
            with mock.patch.dict(os.environ, {"TRUST_PROXY": "", "VERCEL": ""}):
                self.assertEqual(app_module._client_ip(), "9.9.9.9")
            with mock.patch.dict(os.environ, {"TRUST_PROXY": "1"}):
                self.assertEqual(app_module._client_ip(), "6.6.6.6")


if __name__ == "__main__":
    unittest.main()
