# Software Install Approval Assistant — Architecture

> Generated on 2026-11-28 | Moment: **validate** — a 45–50 minute build, demoed once, judged on security judgment

## Summary
A single Python process (FastAPI, server-rendered pages, SQLite) that collects live evidence about a requested tool, applies a YAML policy with deterministic rules, and returns one of four outcomes with the evidence behind it. No LLM takes part in the decision. Missing information never produces an approval.

## Dimensions and Alignment
| Dimension | Value | Signal in the brief |
|---|---|---|
| project_moment | validate | 45–50 minute assessment |
| product_type | web | "an app with a UI dashboard" |
| team_size | 1 | individual assessment |
| user_scale | < 1k | one organisation, weekly requests |
| monthly_budget | free | prototype |
| needs_realtime | false | request and review flow |
| access_pattern | balanced, low volume | store decisions, show dashboard |
| offline | false, but must survive API outages | "Fail safe" |
| latency_critical | false | slow and right beats fast |

Alignment: every item under "Use Now" is needed for L1–L3 or one L4 item.

## Architecture (ASCII)
```
Browser ──> FastAPI (127.0.0.1)
              │
   1 validate input (untrusted)
   2 resolve identity ── data/catalog.yaml
   3 collect evidence ── Homebrew API · NVD API · CISA KEV · source check
              │            (cached; failure = "unavailable")
   4 rules ───────────── data/policy.yaml
   5 decide (precedence, not averaging)
   6 store ───────────── SQLite: requests · assessments · overrides · audit
              │
        Dashboard + human override + recheck command
```

## Architecture (Mermaid)
```mermaid
flowchart LR
  R[Request form] --> V[Validate] --> I[Resolve identity]
  I --> C[Collectors]
  C --> H[Homebrew] & N[NVD] & K[CISA KEV] & S[Source check]
  H & N & K & S --> E[Rules engine]
  P[policy.yaml] --> E
  E --> D{Decision}
  D --> DB[(SQLite + audit chain)] --> UI[Dashboard / override]
```

## Use Now
| Technology | Role | Why now | Replace when |
|---|---|---|---|
| Python 3.11+ | everything | one language, known to the author | not foreseen |
| FastAPI + Uvicorn | web app | typed input validation | not foreseen |
| Jinja2 (autoescape on) + one CSS file | dashboard | no build step; escapes untrusted text | UI needs rich client state |
| SQLite (stdlib `sqlite3`, parameterised) | storage and audit | zero setup | more than one app instance |
| httpx | external APIs | timeouts, simple mocking | not foreseen |
| PyYAML (`safe_load`) | policy and catalog | policy separate from code | policy needs approval workflow |
| pytest | rule and scenario tests | proves fail-safe behaviour | not foreseen |

## Add Later
- **SSO (OIDC)** — add when anyone other than the author can reach the app. Department and reviewer identity must come from it.
- **MDM integration** (Jamf, Intune or Munki self-service) — add when the first real approval must control an install.
- **Installer verification** (download from the catalog URL only, check SHA-256, `codesign`, `spctl`, on an isolated macOS runner) — add when approvals feed MDM.
- **Scheduled recheck** — add when there are real approvals; until then run it by hand.
- **PostgreSQL** — add when a second app instance is needed.

## Don't Use Now
- **LLM in the decision path** — requester text is hostile input and the output must be reproducible. Reconsider for summarising vendor documents for a human, with no write access to decisions.
- **React / Node front end** — second toolchain for a few pages. Reconsider when the UI needs live client state.
- **Docker, Redis, Celery, microservices** — nine requests do not need them. Reconsider when assessments must run in the background at volume.
- **Fetching requester-supplied URLs** — SSRF and malware risk. Reconsider only inside an isolated sandbox.

---

## Core Logic

### Request fields
| Field | Rule |
|---|---|
| requester | required, max 80 |
| department | fixed list from policy |
| tool_name | required, `^[A-Za-z0-9 .+_-]{1,64}$` |
| source_type | `homebrew` or `url` |
| source_url | required if `url`; https only; parsed, never fetched |
| version | `latest` or `^\d+(\.\d+){0,3}$` |
| justification | required, max 1000; **stored and displayed only** |

### Identity
`catalog.yaml` maps a tool to: aliases, category, Homebrew cask token, CPE, official domains. It holds identity, never verdicts. A tool that is not in the catalog can never be auto-approved.

| Tool | Cask token | CPE vendor:product | Category |
|---|---|---|---|
| Visual Studio Code | visual-studio-code | microsoft:visual_studio_code | code_editor |
| Google Chrome | google-chrome | google:chrome | browser |
| AnyDesk | anydesk | anydesk:anydesk | remote_access |
| qBittorrent | qbittorrent | qbittorrent:qbittorrent | p2p |
| Notepad++ | none (no official macOS build) | notepad-plus-plus:notepad\+\+ | code_editor |
| Docker Desktop | docker-desktop | docker:desktop | containers |
| Wireshark | wireshark-app | wireshark:wireshark | packet_capture |
| Tor Browser | tor-browser | torproject:tor_browser | anonymizer |

**Verify every token and CPE against the live APIs before relying on it.** They are written from memory.

### Evidence
Each collector returns `{check, status, facts, source_url, fetched_at}` where status is `ok`, `unavailable` or `not_applicable`.

| Collector | Facts |
|---|---|
| homebrew | version, download URL, sha256 (`no_check` is a finding), homepage, deprecated, disabled, reason |
| nvd | CVEs for the CPE at the assessed version, CVSS, CVE IDs |
| kev | which of those CVE IDs are in CISA KEV |
| source | https, exact official host (and path prefix where listed) |

NVD cautions:
- Without a key the limit is 5 requests per 30 seconds. Cache responses; read `NVD_API_KEY` from the environment if set.
- Read all pages (`totalResults`).
- Zero results can mean a wrong CPE. If the product has no CVEs at all under that CPE, report `unavailable`, not clean.
- A partial version such as `114` is assessed as `114.0.0.0` (conservative); record that assumption as a finding.
- Strip Homebrew build suffixes (`1.2.3,456` → `1.2.3`).

Which collectors run:
- The Homebrew lookup is also required for `url` requests when the catalog has a token, as the reference for the current version.
- BREW-DISABLED, BREW-DEPRECATED and BREW-NOHASH apply only to `homebrew` requests.
- For a `url` request with version `latest`, the actual version is unknown; assess against the current release and record that assumption.

### Rules
Each rule emits a finding: `{id, effect, points, title, detail, evidence}`.

| ID | Condition | Effect |
|---|---|---|
| POL-BAN | category banned by policy | BLOCK |
| POL-DEPT | category restricted and department not allowed | BLOCK |
| POL-COND | category allowed with conditions | CONDITION |
| ID-UNKNOWN | tool not in catalog | REVIEW |
| SRC-UNOFFICIAL | host not official | BLOCK |
| BREW-DISABLED | cask disabled | BLOCK |
| BREW-DEPRECATED | cask deprecated | REVIEW |
| BREW-NOHASH | no pinned checksum | CONDITION if official domain, else REVIEW |
| VER-OLD | pinned version more than N majors behind | BLOCK |
| VULN-KEV | known-exploited CVE affects the version | BLOCK |
| VULN-CRIT | CVSS >= 9.0 affects the version | REVIEW |
| VULN-HIGH | CVSS 7.0–8.9 | points only |
| VER-PINNED / VER-UNKNOWN | pinned version, or its age cannot be judged | REVIEW |
| VULN-UNSCORED | CVE with no severity affects the version | REVIEW |
| DATA-MISSING | a required check is unavailable | REVIEW |
| INPUT-INJECT | justification addresses the reviewer or asks to skip checks | REVIEW |

### Decision
```
if any BLOCK:                      REJECTED
elif any REVIEW:                   NEEDS_REVIEW
elif score >= review_threshold:    NEEDS_REVIEW
elif any CONDITION:                APPROVED_WITH_CONDITIONS
else:                              APPROVED
```
- DATA-MISSING adds no points: unknown is shown as an incomplete score, not as risk.
- Score (0–100, capped) explains and ranks risk. It can only make an outcome stricter; good signals never cancel a BLOCK.
- Any exception during assessment gives NEEDS_REVIEW, never approval.
- A policy file that fails validation stops the app at start-up.
- A BLOCK stands even when other checks are unavailable.

### Policy (`data/policy.yaml`)
```yaml
version: "1.0"
departments: [Engineering, Network Engineering, Security, Finance, Sales, HR, Marketing]
categories:
  code_editor:    {action: allow}
  browser:        {action: allow}
  containers:     {action: restrict, departments: [Engineering, Network Engineering],
                   conditions: ["Confirm a paid Docker licence applies", "No privileged containers without review"]}
  packet_capture: {action: restrict, departments: [Network Engineering, Security],
                   conditions: ["Capture only on networks you are authorised to test", "Treat capture files as sensitive"]}
  remote_access:  {action: ban, reason: "Grants interactive access between machines; common in support scams",
                   alternative: "Screen share in the approved meeting tool"}
  p2p:            {action: ban, reason: "Inbound peer connections and untrusted content",
                   alternative: "Direct download from the distribution mirror, with checksum"}
  anonymizer:     {action: ban, reason: "Bypasses network monitoring and egress controls",
                   alternative: "Ask Security for an isolated research environment"}
thresholds: {review_score: 50, max_major_versions_behind: 2}
required_checks:
  homebrew: [homebrew, nvd, kev]
  url:      [source, nvd, kev]
points: {BLOCK: 60, REVIEW: 30, CONDITION: 10, VULN_HIGH: 15}
cache_ttl_hours: 24
```
A category missing from the policy means NEEDS_REVIEW.

### Expected outcomes (hypotheses for tests, never hardcoded)
| # | Request | Expected | Main reason |
|---|---|---|---|
| 1 | VS Code | APPROVED | official cask, allowed category; live CVEs may change this |
| 2 | Chrome 114 | REJECTED | far behind, known-exploited CVEs; offer current Chrome and fix the vendor portal |
| 3 | AnyDesk (Sales) | REJECTED | banned remote access; offer meeting screen share |
| 4 | qBittorrent | REJECTED | banned P2P; cask disabled for failing Gatekeeper |
| 5 | Notepad++ lookalike | REJECTED | unofficial source |
| 6 | Docker Desktop | APPROVED_WITH_CONDITIONS | licence and privilege conditions |
| 7 | Wireshark (Finance) | REJECTED | department not allowed; route to Network Engineering |
| 8 | Wireshark (Net Eng) | APPROVED_WITH_CONDITIONS | role matches |
| 9 | Tor Browser | REJECTED | banned anonymizer; injection attempt flagged |

Tests must run on recorded fixtures. If live data disagrees with this table, investigate and report it; do not tune rules to match.

### Untrusted input and data leakage
- Justification is never an input to any rule that can relax a decision. The injection pattern check is a tripwire, not the defence.
- Outbound requests carry only catalog tokens and CPEs. Never requester, department or justification. Unknown tools are not sent anywhere.
- Fixed outbound host list: `formulae.brew.sh`, `services.nvd.nist.gov`, `www.cisa.gov`. Redirects off.
- No `|safe` in templates. Only link to URLs built by the app.
- POST routes reject a foreign `Origin` header.

### Override and audit
- Override needs reviewer name, new outcome and a reason of at least 20 characters. Reviewer must differ from requester.
- The original assessment is never edited; the override is a new row.
- `audit` is append-only (SQLite triggers block UPDATE and DELETE) and hash-chained: `hash = sha256(prev_hash + canonical_json)`. This detects edits; it does not stop someone who controls the file from rebuilding the chain.
- Each assessment stores policy version and evidence snapshot.

### Recheck (L4)
`python -m app.recheck` reassesses approved requests with fresh data. A worse result sets the request to NEEDS_REVIEW, writes an audit entry and shows a dashboard banner. It never uninstalls anything.

## Folder Structure
```
install-approval/
├── README.md
├── AI_LOG.md
├── CLAUDE.md
├── requirements.txt
├── .gitignore              # .env, *.db, __pycache__, .cache/
├── data/
│   ├── policy.yaml
│   ├── catalog.yaml
│   └── scenarios.yaml      # the 9 requests
├── app/
│   ├── __main__.py         # python -m app
│   ├── web.py              # routes only
│   ├── models.py           # pydantic models, enums
│   ├── config.py           # load and validate YAML
│   ├── identity.py
│   ├── collectors/         # homebrew.py, nvd.py, kev.py, source.py, http.py
│   ├── rules.py            # evidence -> findings (pure)
│   ├── decision.py         # findings -> outcome (pure)
│   ├── service.py          # pipeline
│   ├── db.py               # schema, queries, audit chain
│   ├── seed.py             # run the scenarios
│   ├── recheck.py
│   ├── templates/          # dashboard, new, detail, audit
│   └── static/style.css
├── tests/
│   ├── fixtures/
│   ├── test_decision.py
│   └── test_scenarios.py
└── docs/
    ├── architecture.md
    ├── results.md
    └── dashboard.png
```
Run: `pip install -r requirements.txt` then `python -m app` (seeds from `data/scenarios.yaml` when the database is empty).

## Build Plan (48 minutes)
| Minutes | Work | Commit |
|---|---|---|
| 0–4 | skeleton, .gitignore, YAML files, this doc | `chore: scaffold and policy` |
| 4–16 | models, rules, decision, form, list, detail (L1) | `feat: L1 request to decision` |
| 16–29 | collectors, cache, fail-safe, score (L2) | `feat: L2 live evidence` |
| 29–38 | seed 9 scenarios, override, audit (L3) | `feat: L3 override and audit` |
| 38–42 | recheck command (L4) | `feat: recheck approved tools` |
| 42–48 | README, AI_LOG, results, screenshot, push | `docs: results and limitations` |

If behind at minute 38, skip recheck. Write AI_LOG entries as problems happen.

## Architecture Decision Records
### ADR-001: Deterministic rules, no LLM
- **Why:** reproducible, testable, not steerable by requester text.
- **Tradeoff:** cannot judge nuance in justifications; humans do that.
- **Revisit when:** a human needs help reading long vendor documents.

### ADR-002: Precedence decides, score explains
- **Why:** an averaged score lets good signals hide a known-exploited CVE.
- **Tradeoff:** blunt; more rejections and reviews.
- **Revisit when:** override data shows a rule is repeatedly reversed.

### ADR-003: False negatives are worse than false positives
- **Why:** a bad install can compromise the organisation; a wrong rejection costs time and has an override.
- **Tradeoff:** reviewer workload.
- **Revisit when:** most NEEDS_REVIEW cases end approved unchanged.

### ADR-004: Four outcomes
- **Why:** conditions and "not sure" are real states that approve/reject cannot express.
- **Tradeoff:** conditions are not enforced until MDM exists.
- **Revisit when:** MDM can enforce them.

### ADR-005: Server-rendered pages and SQLite
- **Why:** fastest path to a working, auditable demo.
- **Tradeoff:** single instance, plain UI.
- **Revisit when:** a second instance or live updates are needed.

## Cost Estimate
- **Now:** zero (public APIs, local process).
- **Next stage:** small hosting cost; MDM and SSO usually already exist.
- **Traps:** NVD rate limits during the live demo (pre-warm the cache); a stale cache passing as current data (expired means unavailable).

## Known Limitations
- No authentication: department and reviewer name are self-declared, so both can be spoofed.
- Approval does not control installs.
- The installer is not downloaded or verified.
- NVD data can be late or incomplete; no CVEs is not proof of safety.
- Catalog and category assignments are maintained by hand.
- Extensions, plugins and container images are not assessed.

## Changelog
| Date | Reason | Changes |
|------|--------|---------|
| 2026-11-28 | Initial generation | — |
