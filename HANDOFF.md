# Handoff — state after L2

Read this first, then `docs/architecture.md` (design) and `CLAUDE.md` (rules that must not be broken).

Run: `pip install -r requirements.txt` then `python -m app` (http://127.0.0.1:8000).
Test: `python -m pytest -q` (no network needed). Env: `APP_DB`, `APP_CACHE`, `PORT`, `NVD_API_KEY`.

## First thing to do
`python -m app.check_sources` on a machine with internet access. The collectors have **never run
against the real APIs**; the AI sandbox could not reach them. Fix whatever it reports.
- NVD response shape and `cpeName` + `isVulnerable` behaviour are unverified. A current release
  that NVD's CPE dictionary does not list yet may behave differently from what the code expects.
- Seen on published pages: cask JSON field names; casks wireshark-app, tor-browser, anydesk,
  visual-studio-code, docker-desktop, qbittorrent; CPEs for tor_browser, anydesk, docker:desktop,
  qbittorrent, visual_studio_code.
- Not checked: google-chrome cask, CPEs for chrome, wireshark and Notepad++, catalog download hosts.

## Done
- L1: form, validation, YAML policy and catalog, source check, rules, decision, storage, dashboard.
- L2: `collectors/{http,homebrew,nvd,kev}.py`, cache with expiry, version choice (`versions.py`),
  rules BREW-*, VER-*, VULN-*, `check_sources.py`, exact-host source matching.
- The six code traps listed after L1 are handled, except that the injection check is still a
  small pattern list.

## Remaining
### L3: operations
- Override table and form: reviewer, new outcome, reason of 20+ characters, reviewer != requester.
- Append-only, hash-chained `audit` table with triggers blocking UPDATE and DELETE.
- Audit page; show effective outcome and original outcome.
- `docs/results.md` and `docs/dashboard.png`, produced from **live** data.

### L4: stretch
- `python -m app.recheck` for approved requests.

### Submission
- Finish README, rewrite AI_LOG entries in the author's words, set commit author, push to GitHub.

## Notes for changes
- Tests replace `http.get_json` with `tests/fakes.py` (hand-written, invented values).
- The nine-scenario test shows the rules work on fake data, not that live results will match.
- Notepad++ has no cask, so its NVD and KEV checks are always unavailable. It is still rejected
  when the source is unofficial.
- A bad response that is valid JSON stays cached for 24 hours; delete `.cache/`.
- NVD HTTP 429 is not retried; it shows as unavailable.
