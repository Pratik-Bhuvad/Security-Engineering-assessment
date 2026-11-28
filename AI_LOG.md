# AI Log

Add only things that really happened. Rewrite entries in your own words before submitting.

## Key prompts
1. Assessment brief + "plan first: decide tech stack, rules, core logic, folder structure".
2. "start l1".
3. "L2 START".

## Where the AI was wrong, insecure or over-confident
1. **Silent skip of a version check (planning).** The AI's first draft of the plan required only
   `source, nvd, kev` for URL requests. The "version too old" rule needs the current release from
   Homebrew, so Chrome 114 from Google's site could have skipped that rule without any warning.
   Fix: a pinned version now makes the Homebrew lookup a required check
   (`config.required_checks`, tested).
2. **Planned fix not carried into the first code (L1).** The AI added the fix above to the plan, then
   wrote `policy.yaml` and the collectors without it. All its tests passed anyway because none
   covered the case. Fix: implemented it and added
   `test_pinned_url_version_requires_current_release_lookup`.
3. **Misleading risk score (L1).** The AI gave each "check unavailable" finding 30 points, so
   Docker Desktop scored 100/100, the same as Tor Browser. Seen by running the nine scenarios.
   Fix: missing data adds no points and the score is labelled incomplete.
4. **Insecure source check (L1, found in L2).** The AI trusted every subdomain of an official
   domain, so `drive.google.com/...` counted as an official Google Chrome download even though
   anyone can upload there. L1 tests passed. Found by rereading the code. Fix: exact hosts, with a
   required path prefix where needed (`collectors/source.py`, tested).

## Unverified AI output (check in L2)
- The collectors were written without access to the real APIs. Tests use hand-written fakes
  (`tests/fakes.py`). The NVD response format and query behaviour are the least certain.
- Run `python -m app.check_sources` to verify, and record here anything that was wrong.
