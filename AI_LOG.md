# AI Log

AI assistant used: Claude. It drafted the plan and wrote the code, tests and documents.

## Key prompts
1. Assessment brief + "plan first: deciding tech stack, rules, logic, folder structure".
2. "start l1".
3. "Create a handoff document mentioning the key steps and decision".
4. "Began with L2 Implementation".

## What I verified myself
- 28 Nov 2026: ran `python -m app.check_sources` on Windows. Homebrew, NVD and KEV answered for all
  seven tools that have a cask; 0 checks unavailable.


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

## Still unverified
- The collectors were written without access to the real APIs and tested with hand-written fakes
  (`tests/fakes.py`). The live run covered current releases only, not an old pinned version.
- A result of 0 CVEs means NVD has none mapped to that version, not that the tool is safe.