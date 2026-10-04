# PhishyLens v3 — Threat Intel & Digital Forensics Workbench

Flask + vanilla-JS workbench for phishing, malware and incident triage. Deploys to Vercel as-is.

## What's new in v3 (all earlier features are unchanged)

| Phase | Feature | Where |
|---|---|---|
| 1 | `.eml` upload **or** paste; Return-Path, Reply-To, X-Originating-IP, Received chain, **SPF/DKIM/DMARC from `Authentication-Results`**, attachment SHA-256/MD5, double-extension and link-mismatch detection | `analyzers/email_analyzer.py` |
| 1 | Log threat detector: Syslog/auth.log, Nginx/Apache, JSON/NDJSON/array → SQLi, XSS, LFI, cmd-injection, Log4Shell, SSRF, scanner UAs, SSH brute force, **encoded PowerShell (auto-decoded), ExecutionPolicy bypass, download cradles, AMSI tamper** | `analyzers/log_analyzer.py` |
| 1 | Network triage: Nmap `-oN`/`-oG`, Wireshark/tshark text & CSV → risky ports, known-vulnerable banners (vsftpd 2.3.4, Samba usermap, …), SYN scans, ping sweeps, cleartext creds, DNS tunnelling | `analyzers/network_analyzer.py` |
| 2 | Auto-enrichment of extracted IPs/hashes (VirusTotal, AbuseIPDB, OTX, ThreatFox…), TTL cache + failure tracking to protect free-tier quotas | `utils/threat_intel.py` |
| 2 | **Explainable score**: `+14% DMARC failed  +9% Urgency language …` — contributions sum *exactly* to the score | `utils/scoring.py`, UI panel |
| 2 | Redirect deep-dive (301/302/303/307/308, ≤10 hops, SSRF-guarded, HEAD-only) + newly-registered-domain check (RDAP) | `analyzers/url_analyzer.py` |
| 3 | Postman-ready API, OpenAPI 3, request IDs, JSON errors, optional API key, rate limit | `app.py`, `utils/api_spec.py`, `docs/` |
| 3 | Internal logging + bug tracker + external-API health, **System Health** tab | `utils/logger.py` |
| 6 | **Deterministic executive summary** (headline, what happened, why it matters, Now/Today/This week actions, key facts — secrets masked) | `utils/summary.py`, `utils/artifacts.py` |
| 6 | **Visual Map**: pure-Python SVG + Mermaid attack diagrams (network map, email path, redirect chain, log timeline, reputation card) and kill-chain SVG; SVG/PNG/Mermaid export | `utils/diagrams.py`, `static/visualmap.js`, `POST /api/diagram` |
| 6 | **Restructured write-up**: TOC, how-to-read box, inline diagrams, timeline (when timestamps exist), merged findings, IOC roles, action checklist, related resources, appendix, print page breaks | `utils/report.py` |
| 5 | **Attack classification badge** + **kill-chain bar** (6 stages, "Attacker reached: X") + **per-technique confidence** + **malware family** chip (ThreatFox / MalwareBazaar only) | `utils/insights.py`, `static/insights.js` |
| 5 | **Sigma rule generator** (per finding, YAML, correlation rules for count-based detections) | `utils/sigma_gen.py`, `static/sigma.js`, `POST /api/sigma` |
| 5 | **Defang IOCs** toggle (default on) for display, copy and exports — API values never change | `utils/defang.py`, `static/defang.js` |
| 5 | **Auto write-up**: Markdown + print-to-PDF HTML built only from the result | `utils/report.py`, `static/report.js`, `POST /api/report` |
| 4 | **MITRE ATT&CK mapping**: every finding mapped to Enterprise ATT&CK techniques → `result.mitre` (techniques, tactics hit, kill-chain stage, one-line attack summary); technique cards, tactic heatmap, ATT&CK Navigator layer export | `utils/mitre_map.py`, `static/mitre.js`, `static/mitre.json` |

## Run

```bash
pip install -r requirements.txt
# put your keys in .env (or set env vars in Vercel)
python app.py            # http://localhost:5000
python -m unittest discover -s tests -v   # offline test suite (network is mocked)
```

Try the files in `samples/` (phishing.eml, web_attack.log, nmap_scan.txt).

### Updating the ATT&CK data

`static/mitre.json` is generated from MITRE's official STIX bundle — technique text is copied, never hand-written.
After a new ATT&CK release:

```bash
python scripts/build_mitre.py                  # downloads enterprise-attack.json from github.com/mitre-attack/attack-stix-data
python -m unittest tests.test_mitre -v         # fails if a mapped technique ID was revoked/renamed
```

If the test reports an unknown ID, update `utils/mitre_map.py` (MITRE lists the replacement in a `revoked-by` relationship).

## API (import `docs/PhishyLens.postman_collection.json` into Postman, or open `/api/openapi.json`)

Success: `{"result": {...}}` · Error: `{"error": "...", "request_id": "..."}` (also in `X-Request-ID` header; grep it in logs).

| Endpoint | Body |
|---|---|
| `POST /api/analyze/url` · `/redirects` | `{"url": "..."}` |
| `POST /api/analyze/email` | `{"raw": "..."}` or multipart `file` (.eml) |
| `POST /api/analyze/logs` | `{"logs": "..."}` or multipart `file` |
| `POST /api/analyze/network` | `{"data": "..."}` or multipart `file` |
| `POST /api/analyze/hash` · `/ip` | `{"hash": ...}` · `{"ip": ...}` |
| `POST /api/enrich` | `{"ips": [...], "hashes": [...]}` |
| `GET /api/system/status · /logs · /errors` | QA monitoring |
| `POST /api/sigma` | `{"finding": {...}, "mode": "logs"}` or `{"findings": [...]}` → Sigma YAML; **422** for finding types with no honest template |
| `POST /api/diagram` | `{"result": {...}, "theme": "dark"\|"print", "defang": false}` → `{type, nodes, edges, svg, mermaid, killchain_svg}` |
| `POST /api/report` | `{"result": {...}, "format": "md"\|"html", "defang": true, "include_sigma": true}` → write-up download |

Postman variables: `baseUrl`, `apiKey`, `caseId`. Analyze, Sigma and Report requests ship with test scripts. `docs/` is generated from
`utils/api_spec.py` (`tests/test_report.py` fails if it goes stale).

Every analysis result also carries `mitre`, `classification`, `kill_chain` and `malware_family` (null unless ThreatFox /
MalwareBazaar actually named a family) — all derived from the findings and intel the analyzers returned.

## Environment variables

`VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `ABUSECH_API_KEY` (free Auth-Key from auth.abuse.ch — MalwareBazaar and ThreatFox reject unauthenticated calls) (+ optional `URLSCAN_API_KEY`, `OTX_API_KEY`) · AI narratives: `DEEPSEEK_API_KEY` and/or `GEMINI_API_KEY` (or `OPENROUTER_API_KEY`), tried in that order with automatic failover; `AI_PROVIDER` picks which to try first. Keys are read from `.env` automatically (real environment variables take precedence) ·
`REQUIRE_API_KEY=1` + `PHISHYLENS_API_KEY=...` to require `X-API-Key` on `/api/*` (the built-in dashboard does not send it — use for API-only deployments) ·
`RATE_LIMIT_PER_MIN` (default 60, `0` disables) · `LOG_LEVEL` · `INTEL_CACHE_TTL` (seconds, default 900).

## Vercel notes

- Request bodies are capped at 4 MB. Functions are time-limited: redirect tracing uses a 7 s budget and 3 s per hop.
- SQLite and the in-memory log/error buffers are per serverless instance (ephemeral). Use the Vercel log viewer for history; every log line carries the request ID.
- VirusTotal free tier is 4 req/min — results are cached and rate-limit responses (429) show up in System Health.
- Redirect tracing only follows HTTP-level redirects; meta-refresh and JavaScript redirects are not executed. Detection is signature/heuristic based — it complements, never replaces, analyst judgement.

## Bugs fixed along the way

Empty-file hashes no longer flagged MALICIOUS · saved cases now record the real recommended action · bad `?limit=` no longer 500s · errors no longer leak exception text to clients · private-IP check now uses `ipaddress` (IPv6-safe) · email auth is read from real headers instead of keyword matching · LLM failures are logged and fall back to an offline explanation.

**Accuracy pass (v3.0.1):** failed / unauthorised intel lookups (e.g. abuse.ch 401s) are reported as failures instead of "clean" results · 1–2 VirusTotal engine hits are no longer "confirmed malicious" · AbuseIPDB whitelisted IPs and OTX-whitelisted indicators are not flagged · Domain Intelligence shows real RDAP / DNS / ASN data (previously placeholder values derived from the verdict) · brand-impersonation check no longer passes lookalikes such as `evilpaypal.com` or flags `/purchase` as Chase · IP-in-URL / free-TLD / subdomain checks use the real hostname · "Unencrypted Channel" only for an explicit `http://` that does not upgrade to HTTPS · email auth findings come from headers only; display-name brand spoofing added · log false positives fixed (`-- MARK --`, `&id=` query params, `shell=/bin/bash`, double-counted SSH attempts) · UDP SNMP/TFTP now flagged · score explanations always sum to the score · critical findings sort first in the UI · Statistics / New Analysis nav work · Hash Lookup tool uses an offline common-password dictionary (the public API it relied on no longer works).
