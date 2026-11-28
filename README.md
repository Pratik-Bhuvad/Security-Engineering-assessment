# Software Install Approval Assistant

Assesses a request to install third-party software on a managed MacBook and explains the decision.

## How this was built
Built with an AI assistant. The AI drafted the build plan, wrote the code and tests.

My part:
- Gave the brief and asked for a plan before any code.
- Directed the build level by level (L1, then L2) and asked for handoff notes between them.
- Ran the source checks against the real APIs on my Windows machine, which the AI could not reach.

## Run
```
pip install -r requirements.txt
python -m app
```
Open http://127.0.0.1:8000. The nine test scenarios are loaded when the database is empty.
Tests: `python -m pytest`. Python 3.11+.

## DashBoard
![App Screenshot](docs/dashboard.png)
![App Screenshot](docs/request_details.png)

## Status: L2
Working: everything in L1, plus live Homebrew cask, NVD and CISA KEV checks, a 24-hour cache,
version and vulnerability rules and a risk score.
**Not yet built:** human override and audit trail (L3), recheck of approved tools (L4).

Source checks passed against the real APIs on 28 Nov 2026 (0 unavailable; Notepad++ skipped, as it
has no cask). To repeat them:
```
python -m app.check_sources
```
The first start takes a minute or two because of NVD rate limits. Set `NVD_API_KEY` to speed it up.
Stored results are not reassessed: if sources were down on first start, delete `install.db`.
To force fresh data, delete `.cache/`.

## Decision logic
Any blocking finding rejects. Otherwise any review finding, or a score of 50+, needs a human.
Otherwise conditions give a conditional approval, and no findings give approval.

| Effect | Rules |
|---|---|
| Reject | banned category, department not allowed, unofficial source, disabled cask, far-outdated version, known-exploited CVE |
| Human review | unknown tool, missing check, deprecated cask, pinned version, critical or unscored CVE, injection phrase |
| Condition | restricted category, no pinned checksum from an official host |
| Score only | high-severity CVEs |

Data sent out: catalog cask names, CPE names and version numbers. Never requester, department or
justification. Download URLs are parsed, never fetched.

## Design
See [docs/architecture.md](docs/architecture.md). Policy: `data/policy.yaml`. Tool identity:
`data/catalog.yaml`. No LLM is used in the decision.

## Known limitations
- No login: requester and department are self-declared and can be spoofed.
- Approval does not control what is installed.
- The injection check is a simple pattern match. The real defence is that justification text
  cannot make a decision more lenient.
- NVD does not map every CVE to a product, so "no CVEs" is not proof of safety.
- High-severity CVEs alone add to the score but do not stop an approval.
- NVD results are not filtered by operating system, so other platforms' CVEs can count.
- The installer is not downloaded or verified.
- Restart the app after editing policy.