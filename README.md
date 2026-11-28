# Software Install Approval Assistant

Assesses a request to install third-party software on a managed MacBook and explains the decision.

## Run
```
pip install -r requirements.txt
python -m app
```
Open http://127.0.0.1:8000. The nine test scenarios are loaded when the database is empty.
Tests: `python -m pytest`. Python 3.11+.

## Status: L1
Working: request form, input validation, tool identity, category and department policy, download
source check, injection tripwire, decision with findings, storage, dashboard.

**Not yet built:** live Homebrew, NVD and CISA KEV checks (L2), human override and audit trail (L3).
Because those required checks are missing, **nothing can be approved yet**: requests that policy
does not block go to NEEDS_REVIEW. This is intended fail-safe behaviour.

## Design
See [docs/architecture.md](docs/architecture.md). Policy: `data/policy.yaml`. Tool identity:
`data/catalog.yaml`. No LLM is used in the decision.

## Known limitations
- No login: requester and department are self-declared and can be spoofed.
- Approval does not control what is installed.
- The injection check is a simple pattern match. The real defence is that justification text
  cannot make a decision more lenient.
- Restart the app after editing policy.
