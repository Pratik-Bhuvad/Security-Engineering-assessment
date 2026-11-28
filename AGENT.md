<!-- planfirst:start -->
## Architecture Reference
Full spec: `./docs/architecture.md` — read before writing code or adding anything.

### Stack (moment: validate, 45–50 minute build)
- Web: FastAPI + Uvicorn, Jinja2 server-rendered, one CSS file
- Storage: SQLite via stdlib `sqlite3`
- HTTP: httpx
- Config: PyYAML
- Tests: pytest

### Agent Rules
- NEVER put an LLM in the decision path.
- NEVER let `justification` or any requester text relax a decision.
- NEVER approve when a required check is unavailable, expired or raised an error.
- NEVER fetch a requester-supplied URL.
- NEVER send requester name, department or justification to an external service.
- NEVER hardcode verdicts or per-scenario logic; policy lives in `data/policy.yaml`, identity in `data/catalog.yaml`.
- NEVER tune a rule only to make an expected scenario outcome pass.
- NEVER use `|safe` in templates, `yaml.load`, or SQL built by string formatting.
- NEVER update or delete assessment or audit rows.
- NEVER commit secrets, `.env` or the database.
- ALWAYS call only the allowed hosts, with timeouts and redirects off.
- ALWAYS attach source URL and fetch time to evidence.
- ALWAYS keep `rules.py` and `decision.py` pure and unit-tested.
- ALWAYS bind to 127.0.0.1.
- ALWAYS verify cask tokens, CPE names and API response shapes against live responses; do not trust memory.
- ALWAYS commit after each level.
- ALWAYS record in `AI_LOG.md` real mistakes as they happen; never invent entries.
- DO NOT add React, Docker, Redis, Celery or an ORM.
<!-- planfirst:end -->

Current progress and remaining work: `./HANDOFF.md`. Update it after each level.
