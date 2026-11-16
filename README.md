# PhishyLens

PhishyLens is a personal project inspired by VirusTotal: which is a lens that analyzes suspicious emails, URLs, logs, and network data to detect phishing and explain why something is risky. I hate phishing, so I built this in the hope that it helps others spot and stop it.

<p align="center">
  <img src="https://img.shields.io/badge/Flask-000000?style=for-the-badge&logo=flask&logoColor=white" alt="Flask" />
  <img src="https://img.shields.io/badge/Vanilla%20JS-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black" alt="Vanilla JavaScript" />
</p>
<p align="center">
  Flask + vanilla-JS workbench for phishing, malware, and incident triage.<br/>
  <b>by dreaith · 2026</b>
</p>


<img width="1280" height="720" alt="Untitled design" src="https://github.com/user-attachments/assets/26074433-95f3-407a-a95a-2537b17f2c64" />


**Jump to:** [Features](#features) · [Interface](#interface) · [Quick start](#quick-start) · [API](#api) · [Configuration](#configuration) · [Intelligence layer](#intelligence-layer) · [Contributing](#contributing)

> Expand the dropdowns (▸) for the long reference sections. Everything is collapsed by default so the page stays short.

## Features

| Area | What it does |
|---|---|
| **Email** | `.eml` upload or paste. Parses Return-Path, Reply-To, Received chain, SPF/DKIM/DMARC (from `Authentication-Results`), attachment hashes, double extensions, link mismatches, display-name spoofing |
| **Logs** | Syslog/auth.log, Nginx/Apache, JSON/NDJSON. Detects SQLi, XSS, LFI, command injection, Log4Shell, SSRF, scanners, SSH brute force, and encoded PowerShell (auto-decoded) |
| **Network** | Nmap and Wireshark/tshark output. Flags risky ports, vulnerable banners, SYN scans, ping sweeps, cleartext creds, DNS tunnelling |
| **URLs** | Redirect tracing (≤10 hops, SSRF-guarded) and newly-registered-domain check via RDAP |
| **Enrichment** | VirusTotal, AbuseIPDB, OTX, ThreatFox, MalwareBazaar, urlscan.io, ip-api, RDAP with TTL cache and failure tracking |
| **Intelligence layer** | Observable/relationship graph, provenance, automated pivoting, explainable correlation, investigations, STIX 2.1 export (see below) |
| **Scoring** | Explainable score: contributions sum exactly to the total |
| **MITRE ATT&CK** | Technique cards, tactic heatmap, Navigator layer export, kill-chain bar, attack classification, malware family chip |
| **Sigma** | Per-finding Sigma YAML generation, with correlation rules for count-based detections |
| **Reports** | Executive summary, Markdown/print-PDF write-up, Visual Map (SVG/Mermaid/PNG export), IOC defanging |
| **API** | OpenAPI 3, Postman collection, request IDs, optional API key, rate limiting |
| **Ops** | System Health tab: internal logs, bug tracker, external-API status |

## Interface

A clean, gray dark theme (with a light theme) built to read quickly during triage. It adapts from small phones to 4K monitors.

| Feature | What it does |
|---|---|
| **Verdict hero** | A compact card with the risk ring and score, the verdict word (Malicious / Suspicious / Benign), confidence, a plain-language reason and the recommended next step |
| **Scan history** | Compact rows with a small risk meter, the hash/IP/URL, time, and "Type · Verdict score". Identical consecutive scans collapse into one row with `×N`. The open scan is marked with an accent bar. Searchable |
| **Statistics** | Total scans, one stacked bar for Malicious / Suspicious / Benign, and a row per verdict with count and percent. Zero counts are dimmed |
| **About** button | Short in-app guide: what PhishyLens is, what each tab analyzes, and how to use it |
| **Color guide** | Explains the severity and technical-value highlight colors used in results |
| **Defang IOCs** | Toggle that shows URLs, domains, IPs and e-mails defanged (`hxxp://`, `evil[.]com`) in results, copied text and exports. API data is never changed |
| **Dark / Light** | One-click theme switch at the top right. The choice is remembered |
| **Display** | Reading comfort: Compact, Comfortable or Large text |
| **Tools panel** | Decode/deobfuscate, IOC extractor and hash lookup (common passwords). On small screens it opens as a drawer from the **Tools** button |
| **Responsive** | Works from 320px phones to 4K. The top bar always fits, long URLs and hashes wrap, and the UI scales up on very large screens |
| **Credit** | "Developed by Dreaith" stays pinned to the bottom-right corner while you scroll |

<details>
<summary><b>How to analyze something (step by step)</b></summary>

1. Pick a tab: **URL**, **Email**, **Hash**, **IP address**, **Logs** or **Network**.
2. Paste the value, or upload a file (`.eml`, log file, Nmap/Wireshark export).
3. Press **Analyze**. The pipeline bar shows progress.
4. Read the verdict card first, then the findings and the score breakdown ("Why this score").
5. Open the Visual Map, MITRE ATT&CK cards and Intelligence & Relationships for context.
6. Export JSON, Markdown, a print-ready write-up, or copy the IOCs (defanged).
7. Reopen any earlier scan from **Scan history** on the left.

</details>

<details>
<summary><b>Reading the colors</b></summary>

| Color | Meaning |
|---|---|
| Red | Malicious / critical. Act immediately |
| Amber | Suspicious / medium. Investigate |
| Green | Benign. No threat found |
| Blue | Links, focus and the active item |

Open **Color guide** in the app for the full list of highlight colors (IPs, domains, URLs, hashes, ATT&CK IDs, commands, secrets).

</details>

<details>
<summary><b>Screen sizes and display options</b></summary>

- **Phones (up to 520px):** the top bar compacts, the sidebar hides, and the verdict card stacks in one column.
- **Tablets and laptops (up to 1100px):** the right panel (statistics, activity, tools) becomes a drawer.
- **Desktops:** three columns: history and navigation, analysis, statistics and tools.
- **Large screens (1900px and up):** the whole UI scales up (1.2x, 1.4x, 1.8x) so text stays comfortable. This uses the CSS `zoom` property (Chrome, Edge, Safari, Firefox 126+).
- **Reading comfort:** Compact, Comfortable and Large text in **Display**.

</details>

## Quick start

```bash
pip install -r requirements.txt
# add keys to .env (or set env vars in Vercel)
python app.py                              # http://localhost:5003
python -m unittest discover -s tests -v    # offline tests (network mocked)
```

Sample inputs are in `samples/` (`phishing.eml`, `web_attack.log`, `nmap_scan.txt`).

## API

<details>
<summary><b>API reference (endpoints and bodies)</b></summary>

Import `docs/PhishyLens.postman_collection.json` into Postman, or open `/api/openapi.json`.

Success: `{"result": {...}}` · Error: `{"error": "...", "request_id": "..."}` (also in the `X-Request-ID` header)

| Endpoint | Body |
|---|---|
| `POST /api/analyze/url` · `/redirects` | `{"url": "..."}` |
| `POST /api/analyze/email` | `{"raw": "..."}` or multipart `file` |
| `POST /api/analyze/logs` | `{"logs": "..."}` or multipart `file` |
| `POST /api/analyze/network` | `{"data": "..."}` or multipart `file` |
| `POST /api/analyze/hash` · `/ip` | `{"hash": ...}` · `{"ip": ...}` |
| `POST /api/enrich` | `{"ips": [...], "hashes": [...]}` |
| `POST /api/sigma` | `{"finding": {...}}` or `{"findings": [...]}`. Returns 422 if no honest template exists |
| `POST /api/diagram` | `{"result": {...}, "theme": "dark"\|"print", "defang": false}` |
| `POST /api/report` | `{"result": {...}, "format": "md"\|"html", "defang": true}` |
| `GET /api/system/status · /logs · /errors` | Monitoring |
| `GET /api/intel/providers` | Provider status (never returns keys) and recipe config errors |
| `POST /api/intel/graph` | `{"result" \| "intel": ..., "focus": id, "types": [...], "max_nodes": 40}` |
| `POST /api/intel/observable` | `{"intel": ..., "id": "domain:example.com"}` |
| `POST /api/intel/pivot` · `GET /api/intel/pivot/<job>` | `{"intel": ..., "seeds": [ids], "limits": {...}, "wait": false}` |
| `POST /api/investigation` · `GET /api/investigation/<id>` | Create / read. `/add`, `/notes`, `/verdict` update it |
| `GET /api/investigation/<id>/stix` | Validated STIX 2.1 bundle |
| `GET /api/cases/search?ioc=<value>` | Saved cases that contained an IOC |

Every analysis result includes `mitre`, `classification`, `kill_chain`, and `malware_family` (null unless ThreatFox/MalwareBazaar names one).

</details>

## Configuration

<details>
<summary><b>Environment variables</b></summary>

| Variable | Purpose |
|---|---|
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY` | Core enrichment |
| `ABUSECH_API_KEY` | Free key from auth.abuse.ch (required for MalwareBazaar/ThreatFox) |
| `URLSCAN_API_KEY`, `OTX_API_KEY` | Optional enrichment |
| `DEEPSEEK_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY` | AI narratives, tried in that order with failover |
| `AI_PROVIDER` | Which provider to try first |
| `REQUIRE_API_KEY=1` + `PHISHYLENS_API_KEY` | Require `X-API-Key` on `/api/*` (for API-only deployments) |
| `RATE_LIMIT_PER_MIN` | Default 60; `0` disables |
| `LOG_LEVEL`, `INTEL_CACHE_TTL` | Logging level; cache seconds (default 900) |

Keys load from `.env`; real environment variables take precedence.

</details>

## Intelligence layer

Every analysis result now also carries an additive `intel` block (existing fields are unchanged). It is built from the deterministic findings; AI stays an optional narrative on top and never decides a verdict.

```
artifact -> IOC extraction -> observables + relationships -> provider assertions (provenance)
         -> correlation rules -> (optional) pivots -> investigation -> STIX 2.1 bundle
```

| Piece | Where | Notes |
|---|---|---|
| Observables and relationships | `intel/models.py`, `intel/extract.py` | Deterministic IDs (`domain:example.com`). Built from structured result fields, not by parsing evidence strings. Relationship names are an open vocabulary (`contains`, `has-host`, `resolves-to`, `redirects-to`, `sent-from`, ...). |
| Provider interface | `intel/providers/base.py`, `legacy.py` | `IntelligenceProvider` with `lookup_ip/domain/url/hash` and `extract_relationships`. The existing providers are wrapped, not rewritten: VirusTotal, AbuseIPDB, OTX, ThreatFox, MalwareBazaar, urlscan.io, ip-api, RDAP. Providers can be disabled with `PHISHYLENS_PROVIDERS_DISABLED=otx,ipapi`. |
| YAML providers | `config/providers/*.yaml`, `intel/providers/yaml_provider.py` | Add a simple HTTP source without Python. Shipped recipes: Shodan InternetDB (exposed ports/hostnames/CVEs, keyless), VirusTotal relations and OTX passive DNS (pivot data only). |
| Provenance and conflicts | `intel/verdict.py` | Each source's answer is kept as a supporting / contradicting / unavailable / context assertion with a retrieval time. First/last seen come only from provider-supplied dates and are empty otherwise. Disagreement yields `disputed`, never an averaged verdict. abuse.ch sources count as one independent origin. |
| Correlation | `intel/correlate.py` | Declarative rules that list which findings were required, which raised confidence, what corroborated and what contradicted. The existing `correlate_evidence` is untouched. |
| Score assessment | `intel/correlate.py::assess` | Shows an intel-corroborated score as explicit rows (+corroboration, -conflict, +correlation). It does NOT overwrite the reported `score`/`verdict`; both are shown. |
| Pivot engine | `intel/pivot.py`, `intel/budget.py` | Analyst-triggered, breadth-first. Defaults: depth 1, 25 new nodes, 20 requests, 20 s, per-call timeout 6 s, 4 workers (`config/intel.yaml`, clamped to hard maximums). Visited-set prevents repeats and cycles; private/reserved IPs are never queried; results are cached; local per-provider rate limits and a back-off after HTTP 429. urlscan.io (which submits the URL) is skipped unless `allow_unsafe` is sent. |
| Investigations | `intel/store.py` | Extra SQLite tables in the same database (`investigations`, `ioc_index`): graph, assertions, notes, analyst verdict, pivot history. `ioc_index` powers "seen in N other cases". |
| STIX 2.1 | `intel/stix.py` | Hand-built (no `stix2` dependency): SCOs (ipv4-addr, ipv6-addr, domain-name, url, email-addr, file), observed-data, indicator (only for flagged observables), malware, vulnerability, attack-pattern (with MITRE reference), relationship, note (provenance, including disagreement), report. IDs are deterministic. `validate_bundle` checks required properties, ID format, timestamps and referential integrity; the export endpoint refuses to return an invalid bundle. |

In the UI the result gets an **Intelligence & Relationships** section: correlation with its contributions, a filterable graph, an observable detail panel (verdict with supporting/contradicting/unavailable sources, history, relationships, related cases) and actions **Enrich**, **Pivot**, **Relationships**, **Add to investigation**, **Related cases**, **Export STIX**. Pivot progress shows completed / failed / skipped steps with reasons.

<details>
<summary><b>Provider recipes (YAML)</b></summary>

```yaml
provider:
  name: shodan_internetdb
  display: "Shodan InternetDB"
  base_url: "https://internetdb.shodan.io"      # https only, host must be allowed
  authentication: {type: none}                    # or header/query with `env: SOME_API_KEY` (a variable NAME)
  endpoints:
    ipv4:
      path: "/{identifier}"                       # only {identifier} may be substituted
      neutral: true                               # context only, not a reputation vote
      extract: {ports: "$.ports"}
      pivots:
        - {relation: resolves-to, type: domain, source: "$.hostnames", direction: in}
```

Recipes are validated and fail safe: an invalid recipe is skipped and reported under `config_errors` of `/api/intel/providers`. Secrets never live in YAML (only the environment-variable name); unknown keys, non-HTTPS URLs, IP hosts, hosts outside the allow-list (`ALLOWED_HOSTS` in `yaml_provider.py` plus `allowed_hosts` in `config/intel.yaml`), path tricks and literal secrets are rejected. Redirects are not followed and responses are capped at 1 MB.

</details>

<details>
<summary><b>Security notes</b></summary>

- All outbound intel calls go to fixed, allow-listed hosts; analyzed URLs are only sent as data. The redirect tracer keeps its existing SSRF guard.
- Provider and client JSON is treated as untrusted: node/edge types and values are re-validated, sizes are capped, and the UI writes everything with `textContent`.
- `X-Forwarded-For` is only trusted for rate limiting when `TRUST_PROXY=1` (or on Vercel). `/api/system/status` no longer returns the database path.
- Pivoting sends IOCs to third-party providers; it only happens on an explicit analyst action.

</details>

<details>
<summary><b>Design decisions</b></summary>

- **Two correlation engines, deliberately.** `utils/scoring.py::correlate_evidence` owns the named legacy scenarios in the "Evidence Correlation" section (unchanged). `intel/correlate.py` owns the rule-based, explainable correlation in the Intelligence panel. They read the same findings; a test fails if a high-confidence new rule coexists with a legacy conclusion of only "LOW".
- **Primary score vs. intelligence corroboration.** The score, verdict and recommended action come only from the original analyzers. `intel.assessment` is a separate, informational "would move N% to M%" with explicit rows; a test proves the intel layer leaves every existing field unchanged in all six modes.
- **Context is not a vote.** ip-api (hosting/proxy), RDAP, Shodan InternetDB and the passive-DNS recipes are context sources: never counted as supporting/contradicting evidence, corroboration, or STIX indicators.
- **Two caches, both bounded.** Legacy provider results (`utils/threat_intel._CACHE`) and pivot step results (`intel/budget.CACHE`) are separate namespaces on purpose; both use `utils/ttl_cache.TTLCache` (thread-safe LRU + TTL, 2000 entries).
- **Provenance is as supplied.** Assertions are recorded as given to the API and are not authenticated; STIX notes say so. Treat the API as single-tenant.

</details>

<details>
<summary><b>Graph</b></summary>

Overview shows the artifact plus the highest-priority observables (max 24). Select a node for details; **Focus** centres it (incoming left, outgoing right), **Expand** (or double-click) reveals its neighbours, **Collapse** hides branches reachable only through it, chips filter observable types and relationship names, scroll/pinch zooms, drag pans, `+ - 0` and arrow keys work when the graph is focused. A `+N` badge marks nodes with relationships not currently shown. The server keeps at most 150 observables per graph.

</details>

<details>
<summary><b>Verification status</b></summary>

Offline: 317 tests (`python -m unittest discover -s tests`). Live checks are opt-in and never print keys:

```bash
PHISHYLENS_LIVE=1 PHISHYLENS_LIVE_ENV=.env python tests/live/verify_providers.py   # 9 checks per provider
PHISHYLENS_LIVE=1 PHISHYLENS_LIVE_ENV=.env python tests/live/flows_live.py          # url/hash/ip/email/logs/network end to end
```

| Provider | Live verified |
|---|---|
| VirusTotal, AbuseIPDB, VirusTotal relations (YAML) | Yes, with a real key (auth, request, parsing, invalid key, cache, timeout; 429 handling is mocked only) |
| RDAP, ip-api, Shodan InternetDB | Yes (keyless) |
| OTX, OTX passive DNS, ThreatFox, MalwareBazaar, urlscan.io | **Not live verified: no credentials were available** |

STIX bundles from all six analysis modes pass per-object validation against the OASIS `cti-stix2-json-schemas` (JSON Schema 2020-12, via `jsonschema`) plus UUIDv5/namespace and relationship-type checks. This is not the official `stix2-validator` (not installed). The OASIS `bundle.json` has no entry for `note`, so objects are validated individually. To reproduce: clone the schema repo and set `PHISHYLENS_STIX_SCHEMAS=<clone>/schemas` before running the test suite.

</details>

<details>
<summary><b>Known limitations</b></summary>

- Pivot jobs, the pivot cache and the limiter are in memory per process; on serverless hosts send `"wait": true`. Investigations live in the instance's SQLite file (ephemeral on Vercel).
- ip-api's free tier is plain HTTP (IPs are sent unencrypted); disable with `PHISHYLENS_PROVIDERS_DISABLED=ipapi` for pivots, but the domain-enrichment path of the original analyzers still calls it.
- Timed-out provider calls are abandoned, not cancelled; they run to their own HTTP timeout in a shared 8-thread pool.
- Behind a reverse proxy without `TRUST_PROXY=1`, all clients share one rate-limit bucket.
- The IOC list in the existing results view is not paginated (hundreds of IOCs make a long page); the graph is capped separately.
- Hash-analysis scores remain fixed values, unchanged from before. Only Shodan InternetDB was added as a new provider (no Shodan API key support).

</details>

## Maintenance

<details>
<summary><b>Updating ATT&CK data</b></summary>

```bash
python scripts/build_mitre.py             # fetches MITRE's STIX bundle
python -m unittest tests.test_mitre -v    # fails on revoked/renamed technique IDs
```

If a test reports an unknown ID, update `utils/mitre_map.py`.

</details>

<details>
<summary><b>Vercel notes</b></summary>

- Request bodies are capped at 4 MB. Redirect tracing has a 7 s budget (3 s per hop).
- SQLite and in-memory buffers are per instance (ephemeral). Use the Vercel log viewer for history.
- VirusTotal free tier is 4 req/min. Results are cached.
- Only HTTP redirects are followed (no meta-refresh or JS).
- Detection is heuristic. It supports analyst judgement and doesn't replace it.

</details>

## Contributing

PhishyLens is open for editing and enhancement. Ideas, bug fixes, new detections, and improvements are all welcome.

1. Fork the repo and create a branch (`git checkout -b feature/your-idea`)
2. Make your changes and run the tests: `python -m unittest discover -s tests -v`
3. Open a pull request describing what you changed and why

  <img src="https://img.shields.io/badge/PRs-welcome-brightgreen?style=for-the-badge" alt="PRs welcome" />
Thanks!
