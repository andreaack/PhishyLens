"""Opt-in end-to-end flows with REAL network access (keyless providers always; keyed ones only if their env var is set).

    PHISHYLENS_LIVE=1 python tests/live/flows_live.py

Each flow: analysis -> IOC extraction -> enrichment -> relationships -> pivot (real providers) -> correlation -> ATT&CK
-> risk -> investigation -> STIX export (validated). Safe indicators only (example.com, public DNS, EICAR hash,
the bundled samples). Prints a PASS/FAIL line per check; exit code 1 on any FAIL.
"""
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
os.environ["PHISHYLENS_SKIP_DOTENV"] = "1"
import tempfile
os.environ["DB_PATH"] = os.path.join(tempfile.gettempdir(), "phishylens_live_flows.db")
if os.path.exists(os.environ["DB_PATH"]):
    os.remove(os.environ["DB_PATH"])

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from verify_providers import load_provider_keys_from_env_file  # noqa: E402  (loads provider keys only, never prints them)

load_provider_keys_from_env_file(os.getenv("PHISHYLENS_LIVE_ENV", ""))
import app as A  # noqa: E402
from intel.stix import isolated_objects, validate_bundle  # noqa: E402

S = os.path.join(ROOT, "samples")
rd = lambda n: open(os.path.join(S, n), encoding="utf-8", errors="replace").read()
FLOWS = {
    "url": ("/api/analyze/url", {"url": "http://example.com/"}),
    "hash": ("/api/analyze/hash", {"hash": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"}),
    "ip": ("/api/analyze/ip", {"ip": "8.8.8.8"}),
    "email": ("/api/analyze/email", {"raw": rd("phishing.eml")}),
    "logs": ("/api/analyze/logs", {"logs": rd("web_attack.log")}),
    "network": ("/api/analyze/network", {"data": rd("nmap_scan.txt")}),
}
fails = []


def check(flow, name, ok, note=""):
    print(f"  {'PASS' if ok else 'FAIL'}  {flow:8s} {name}" + (f"  - {note}" if note else ""))
    if not ok:
        fails.append((flow, name))


def main():
    c = A.app.test_client()
    post = lambda u, b: c.post(u, data=json.dumps(b), content_type="application/json")
    for flow, (url, body) in FLOWS.items():
        A._RATE.clear()
        t0 = time.time()
        r = post(url, body)
        check(flow, "analysis HTTP 200", r.status_code == 200, f"{time.time() - t0:.1f}s")
        if r.status_code != 200:
            continue
        res = r.get_json()["result"]
        for k in ("verdict", "score", "findings", "score_explanation", "mitre", "recommended_action", "case_number", "intel"):
            check(flow, f"has {k}", k in res)
        intel = res["intel"]
        nodes = {n["id"]: n for n in intel["graph"]["nodes"]}
        check(flow, "IOC graph built", len(nodes) >= 2, f"{len(nodes)} observables / {len(intel['graph']['edges'])} relationships")
        check(flow, "every edge endpoint exists", all(e["src"] in nodes and e["dst"] in nodes for e in intel["graph"]["edges"]))
        check(flow, "score unchanged by intel", intel["assessment"]["base_score"] == res["score"])
        seeds = [i for i, n in nodes.items() if n["type"] in ("ipv4", "domain", "hash")][:3]
        pv = None
        if seeds:
            t0 = time.time()
            pr = post("/api/intel/pivot", {"intel": intel, "seeds": seeds, "wait": True, "limits": {"max_depth": 1, "max_requests": 12}})
            check(flow, "pivot HTTP 200", pr.status_code == 200, f"{time.time() - t0:.1f}s")
            if pr.status_code == 200:
                pv = pr.get_json()
                s = pv["summary"]
                check(flow, "pivot within limits", s["requests_used"] <= 12 and s["depth_limit"] <= 1,
                      f"used {s['requests_used']}/12, completed={s['completed']} failed={s['failed']} skipped={s['skipped']}")
                print("          stopped_because:", s.get("stopped_because") or "finished within limits")
                for st in pv["steps"][:6]:
                    print(f"          step {st['display']:22s} {st['type']:7s} {st['status']:9s} {st['reason'][:60]}")
                ids = [n["id"] for n in pv["graph"]["nodes"]]
                check(flow, "no duplicate nodes", len(ids) == len(set(ids)))
        inv = post("/api/investigation", {"result": res, "title": f"live-{flow}"}).get_json()["id"]
        if pv:
            post(f"/api/investigation/{inv}/add", {"intel": {"graph": pv["graph"], "assertions": pv["assertions"]}})
        sr = c.get(f"/api/investigation/{inv}/stix")
        check(flow, "STIX export HTTP 200", sr.status_code == 200)
        if sr.status_code == 200:
            b = sr.get_json()
            check(flow, "STIX internally valid", validate_bundle(b) == [], f"{len(b['objects'])} objects")
            check(flow, "no isolated STIX objects", isolated_objects(b) == [])
    print("\nFAILED:" if fails else "\nALL CHECKS PASSED", fails or "")
    return 1 if fails else 0


if __name__ == "__main__":
    if os.getenv("PHISHYLENS_LIVE") != "1":
        print("Set PHISHYLENS_LIVE=1 to run live flows."); sys.exit(2)
    sys.exit(main())
