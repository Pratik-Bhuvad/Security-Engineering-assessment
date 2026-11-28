# AI Log

Add only things that really happened. Rewrite entries in your own words before submitting.

## Key prompts
1. Assessment brief + "plan first: decide tech stack, rules, core logic, folder structure".
2. "start l1".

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

## Unverified AI output (check in L2)
- Homebrew cask tokens and CPE names in `data/catalog.yaml` were written from the model's memory.
