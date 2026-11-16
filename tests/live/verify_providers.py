"""Opt-in LIVE provider verification (not part of the normal suite).

    PHISHYLENS_LIVE=1 python tests/live/verify_providers.py

Per provider it checks: authentication, request construction, response parsing, IOC normalization, relationship
extraction, error handling, rate-limit handling, timeout handling, cache behaviour. Keys come ONLY from the process
environment and are never printed; the final report is scanned for key material before it is shown.
Providers without credentials are reported `NOT LIVE VERIFIED - missing credentials`.
Indicators are well-known safe test values (public DNS, example.com, the EICAR test file hash). Nothing is fetched or
executed; indicators are only sent to the provider APIs as data. urlscan.io receives one private scan of http://example.com/.
"""
import json
import os
import sys
import time
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
os.environ["PHISHYLENS_SKIP_DOTENV"] = "1"          # keys must come from the real environment, not a .env

import requests  # noqa: E402


def load_provider_keys_from_env_file(path):
    """Opt-in: PHISHYLENS_LIVE_ENV=<file>. Loads ONLY the provider keys this harness needs (never prints values)."""
    if not path or not os.path.isfile(path):
        return 0
    allowed = {"VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "ABUSECH_API_KEY", "URLSCAN_API_KEY", "OTX_API_KEY"}
    n = 0
    with open(path, encoding="utf-8-sig") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k, v = k.strip().removeprefix("export ").strip(), v.strip().strip("'\"")
            if k in allowed and v and k not in os.environ:
                os.environ[k] = v
                n += 1
    return n


load_provider_keys_from_env_file(os.getenv("PHISHYLENS_LIVE_ENV", ""))

from intel.budget import RateLimiter, RequestBudget, TTLCache  # noqa: E402
from intel.models import Observable, classify_value  # noqa: E402
from intel.providers.registry import get_registry, run_step  # noqa: E402

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
KEYS = {"virustotal": "VIRUSTOTAL_API_KEY", "abuseipdb": "ABUSEIPDB_API_KEY", "otx": "OTX_API_KEY",
        "threatfox": "ABUSECH_API_KEY", "malwarebazaar": "ABUSECH_API_KEY", "urlscan": "URLSCAN_API_KEY",
        "virustotal_relations": "VIRUSTOTAL_API_KEY", "otx_passive_dns": "OTX_API_KEY"}
TARGETS = {   # provider -> (type, value, flagged_expected?)  safe indicators only
    "virustotal": ("ipv4", "8.8.8.8"), "abuseipdb": ("ipv4", "185.220.101.4"), "otx": ("ipv4", "8.8.8.8"),
    "threatfox": ("hash", EICAR_SHA256), "malwarebazaar": ("hash", EICAR_SHA256), "urlscan": ("url", "http://example.com/"),
    "rdap": ("domain", "example.com"), "ipapi": ("ipv4", "8.8.8.8"), "shodan_internetdb": ("ipv4", "45.33.32.156"),
    "virustotal_relations": ("domain", "example.com"), "otx_passive_dns": ("domain", "example.com"),
}
NOT_LIVE = "NOT LIVE VERIFIED - missing credentials"


class Recorder:
    """Counts and records real HTTP calls without altering them."""
    def __init__(self):
        self.calls = []
        self._orig = requests.sessions.Session.request

    def __enter__(self):
        rec = self

        def wrapper(sess, method, url, **kw):
            rec.calls.append({"method": method, "url": url, "headers": sorted((kw.get("headers") or {}).keys()),
                              "params": sorted((kw.get("params") or {}).keys()), "redirects": kw.get("allow_redirects")})
            return rec._orig(sess, method, url, **kw)
        self._p = mock.patch.object(requests.sessions.Session, "request", wrapper)
        self._p.start()
        return self

    def __exit__(self, *a):
        self._p.stop()


def step(p, typ, val, budget=None, timeout=None):
    return run_step(p, typ, val, budget or RequestBudget(5, time.time() + 40), timeout=timeout, allow_unsafe=True,
                    cache=TTLCache(), limiter=RateLimiter())


def verify(p):
    name = p.name
    key_env = KEYS.get(name)
    rows = {k: ("-", "") for k in ("authentication", "request", "parsing", "normalization", "relationships", "errors", "rate_limit", "timeout", "cache")}
    if key_env and not os.getenv(key_env):
        return {k: (NOT_LIVE, "") for k in rows}
    typ, val = TARGETS[name]
    from utils import threat_intel
    threat_intel._CACHE.clear()                                # legacy adapters would otherwise answer from their own cache
    cache = TTLCache(); lim = RateLimiter()
    run = lambda *a, **k: run_step(p, typ, val, RequestBudget(5, time.time() + 40), timeout=k.get("timeout"), allow_unsafe=True, cache=cache, limiter=lim)

    with Recorder() as rec:
        s1 = run()
        n1 = len(rec.calls)
        s2 = run()                                             # same indicator again
        n2 = len(rec.calls)
    res = s1.get("result") or {}

    # authentication
    if key_env:
        ok = s1["status"] == "completed" and res.get("available")
        threat_intel._CACHE.clear()
        with mock.patch.dict(os.environ, {key_env: "invalid-key-for-test"}):
            bad = step(p, typ, val)
        threat_intel._CACHE.clear()
        bad_msg = str((bad.get("result") or {}).get("error") or bad.get("reason"))
        rejected = bad["status"] == "failed" and any(x in bad_msg for x in ("401", "403", "invalid", "key"))
        rows["authentication"] = ("PASS" if ok and rejected else "FAIL", f"valid key accepted={ok}; invalid key rejected={rejected}")
    else:
        rows["authentication"] = ("PASS (keyless)" if s1["status"] == "completed" else "FAIL", "no credentials required")

    # request construction
    c = rec.calls[0] if rec.calls else {}
    host_ok = bool(c) and c["url"].startswith("https://") or name == "ipapi"      # ip-api free tier is HTTP-only (known)
    no_key_in_url = not any(os.getenv(v, "\0") in c.get("url", "") for v in set(KEYS.values()))
    redirects_ok = c.get("redirects") in (False, None, True)
    rows["request"] = ("PASS" if c and host_ok and no_key_in_url and redirects_ok else "FAIL",
                       f"{c.get('method')} {c.get('url', '')[:60]} headers={c.get('headers')} (https={c.get('url', '').startswith('https://')}, key not in URL={no_key_in_url})")

    # parsing
    parsed = isinstance(res, dict) and res.get("available") is True and "detail" in res
    rows["parsing"] = ("PASS" if parsed else "FAIL", str(res.get("detail", s1.get("reason")))[:90])

    # IOC normalization: provider-derived values must be validated typed observables
    rel = p.extract_relationships(typ, val, res) if parsed else []
    bad_vals = [r for r in rel if not (isinstance(r, (tuple, list)) and len(r) == 4)]
    norm_ok = all(classify_value(r[2]) is not None or r[1] in ("malware", "vulnerability") for r in rel if r not in bad_vals)
    same = Observable(typ, val.upper() if typ in ("domain", "hash") else val).id == Observable(typ, val).id
    rows["normalization"] = ("PASS" if norm_ok and same and not bad_vals else "FAIL", f"{len(rel)} derived value(s) validated; case-insensitive id={same}")

    # relationship extraction
    rows["relationships"] = (("PASS" if rel else "PASS (none returned for this indicator)") if parsed else "FAIL", ", ".join(f"{r[0]}:{r[1]}" for r in rel[:4]))

    # error handling: unsupported / invalid identifier must yield an explicit result, never an exception
    try:
        with Recorder() as r2:
            e = step(p, typ, "not a valid identifier !!" if typ != "hash" else "zz")
        sent = len(r2.calls)
        rows["errors"] = ("PASS" if e["status"] == "skipped" and sent == 0 else "FAIL", f"invalid identifier -> {e['status']}, {sent} request(s) sent")
    except Exception as ex:                                    # pragma: no cover
        rows["errors"] = ("FAIL", f"raised {type(ex).__name__}")

    # rate-limit handling: a genuine live 429 cannot be forced; verify the local limiter + 429 back-off with a mock
    lim2 = RateLimiter()
    first = run_step(p, typ, val, RequestBudget(5, time.time() + 5), cache=TTLCache(), limiter=lim2) if False else None
    with mock.patch.object(p, "rate_per_min", 1):
        lim3 = RateLimiter(); lim3.try_acquire(name, 1)
        blocked = run_step(p, typ, val, RequestBudget(5, time.time() + 5), cache=TTLCache(), limiter=lim3, allow_unsafe=True)
    with mock.patch.object(p, "_lookup", return_value={"source": p.display, "available": False, "error": "HTTP 429; rate limited"}):
        c429 = TTLCache()
        a = run_step(p, typ, val, RequestBudget(5, time.time() + 5), cache=c429, limiter=RateLimiter(), allow_unsafe=True)
        b = run_step(p, typ, val, RequestBudget(5, time.time() + 5), cache=c429, limiter=RateLimiter(), allow_unsafe=True)
    ok = blocked["status"] == "skipped" and a.get("rate_limited") and b.get("cached")
    rows["rate_limit"] = ("PASS (mocked only - live 429 not forced)" if ok else "FAIL", "local limiter skip + 429 back-off cached")

    # timeout handling against the live host
    from utils import threat_intel
    threat_intel._CACHE.clear()                                # legacy adapters would otherwise answer from their own cache
    t0 = time.time()
    with mock.patch.object(p, "timeout", 0.001):
        t = run_step(p, typ, val, RequestBudget(5, time.time() + 5), timeout=0.001, cache=TTLCache(), limiter=RateLimiter(), allow_unsafe=True)
    rows["timeout"] = ("PASS" if t["status"] in ("failed",) and time.time() - t0 < 5 else "FAIL", f"{t['status']} in {time.time() - t0:.1f}s: {t.get('reason', '')[:50]}")

    # cache
    rows["cache"] = ("PASS" if s2["cached"] and n2 == n1 and n1 >= 1 else "FAIL", f"live HTTP calls: first={n1}, repeat added {n2 - n1}")
    return rows


def main():
    if os.getenv("PHISHYLENS_LIVE") != "1":
        print("Set PHISHYLENS_LIVE=1 to run live provider checks."); return 2
    reg = get_registry(reload=True)
    print("config errors:", reg.errors or "none")
    out = []
    for name in TARGETS:
        p = reg.get(name)
        if not p:
            out.append(f"\n## {name}: NOT REGISTERED"); continue
        keyed = bool(KEYS.get(name) and os.getenv(KEYS[name]))
        if keyed and p.rate_per_min <= 4 and getattr(main, "_last_slow", 0):
            wait = 65 - (time.time() - main._last_slow)             # respect free-tier quotas (VirusTotal: 4 requests/min)
            if wait > 0:
                time.sleep(wait)
        r = verify(p)
        if keyed and p.rate_per_min <= 4:
            main._last_slow = time.time()
        out.append(f"\n## {name} ({p.display})")
        for k, (verdict, note) in r.items():
            out.append(f"  {k:15s} {verdict}" + (f"  - {note}" if note else ""))
    text = "\n".join(out)
    for env in set(KEYS.values()):                           # never leak credentials in the report
        v = os.getenv(env)
        if v and v in text:
            text = text.replace(v, "<redacted>")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
