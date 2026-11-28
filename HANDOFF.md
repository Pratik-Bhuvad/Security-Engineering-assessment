# Handoff — state after L1

Read this first, then `docs/architecture.md` (design) and `CLAUDE.md` (rules that must not be broken).

Run: `pip install -r requirements.txt` then `python -m app` (http://127.0.0.1:8000).
Test: `python -m pytest -q` (27 passing at L1). Env: `APP_DB`, `PORT`. Delete `install.db` to re-seed.

## Done in L1
| Area | What exists | Where |
|---|---|---|
| Request input | Validated form and model; tool name and version restricted by pattern | `app/models.py`, `templates/new.html` |
| Policy | YAML, validated at start-up; allow / restrict / ban, conditions, alternatives | `data/policy.yaml`, `app/config.py` |
| Identity | 8 tools, exact name or alias match; unknown tool goes to review | `data/catalog.yaml`, `app/identity.py` |
| Source check | https, official host, no user info, odd port, backslash or non-ASCII; URL never fetched | `app/collectors/source.py` |
| Fail safe | Missing collector, collector error or engine error never approves | `app/collectors/__init__.py`, `app/service.py` |
| Rules | ID-DEPT, ID-UNKNOWN, POL-MISSING, POL-BAN, POL-DEPT, POL-COND, SRC-UNOFFICIAL, DATA-MISSING, INPUT-INJECT | `app/rules.py` |
| Decision | BLOCK > REVIEW > score threshold > CONDITION > APPROVED; missing data adds no points | `app/decision.py` |
| Storage | `requests` and `assessments` tables, insert only (by convention) | `app/db.py` |
| Dashboard | Counts, list, detail with findings, evidence and alternative | `app/web.py`, `app/templates/` |
| Web safety | Binds 127.0.0.1, trusted hosts, Origin check on POST, CSP, autoescaping | `app/web.py`, `app/__main__.py` |
| Scenarios | All 9 seeded when the database is empty | `data/scenarios.yaml`, `app/seed.py` |
| Docs | README, AI_LOG (3 entries), plan | root, `docs/` |

## Scenario results at L1
Rejected: 3 AnyDesk, 4 qBittorrent, 5 Notepad++ lookalike, 7 Wireshark (Finance), 9 Tor Browser.
Needs review (live checks missing): 1 VS Code, 2 Chrome 114, 6 Docker Desktop, 8 Wireshark (Network Eng).

## Remaining
### L2: live data
- Collectors `homebrew`, `nvd`, `kev`; register them in `COLLECTORS`.
- Cache with `cache_ttl_hours` (currently unused). Expired cache means `unavailable`.
- Rules BREW-DISABLED, BREW-DEPRECATED, BREW-NOHASH, VER-OLD, VULN-KEV, VULN-CRIT, VULN-HIGH.
- A pinned version requested through Homebrew must go to REVIEW (not implemented).
- Verify every cask token and CPE in `catalog.yaml` against live responses. None are verified.

### L3: operations
- Override table and form: reviewer, new outcome, reason of 20+ characters, reviewer != requester.
- Append-only, hash-chained `audit` table with triggers blocking UPDATE and DELETE.
- Audit page; show effective outcome and original outcome.
- `docs/results.md` and `docs/dashboard.png`.

### L4: stretch
- `python -m app.recheck` for approved requests.

### Submission
- Finish README, rewrite AI_LOG entries in the author's words, set commit author, push to GitHub.

## Traps in the current code (handle during L2)
1. Only `unavailable` raises DATA-MISSING. A **required** check returning `not_applicable` passes
   silently. Treat it as missing unless a rule explicitly accounts for it.
2. `collect_all` overwrites `fetched_at` with the current time. Cached evidence must keep its
   original fetch time.
3. Finding points come from `effect.value`, so an INFO finding scores 0. VULN-HIGH needs
   `policy.points.VULN_HIGH` passed explicitly.
4. A pinned version of a tool with no cask (e.g. Notepad++) has no current release to compare
   against. It must go to REVIEW, not skip VER-OLD.
5. Tests call the real pipeline. Once collectors use the network, stub them with fixtures.
   `test_missing_live_data_never_approves` must then force the failure itself.
6. The injection check is a small pattern list and is easy to rephrase around.

## Environment limit
The AI sandbox used for L1 could not reach formulae.brew.sh, services.nvd.nist.gov or
www.cisa.gov. Another agent should test its own access. Hand-written fixtures must be labelled
as such and checked against real responses.
