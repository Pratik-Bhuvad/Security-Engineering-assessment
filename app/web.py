"""HTTP routes only. Decision logic lives elsewhere."""
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from pydantic import ValidationError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import db
from .config import load_catalog, load_policy
from .models import Outcome, SoftwareRequest
from .service import assess

HERE = Path(__file__).parent
FIELDS = ["requester", "department", "tool_name", "source_type", "source_url", "version", "justification"]


def create_app(db_path: str) -> FastAPI:
    policy, catalog = load_policy(), load_catalog()
    db.init(db_path)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    templates = Jinja2Templates(directory=HERE / "templates")
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    @app.middleware("http")
    async def protect(request: Request, call_next):
        origin = request.headers.get("origin")
        if request.method == "POST" and origin and urlsplit(origin).netloc != request.headers.get("host"):
            return PlainTextResponse("Cross-origin request refused", status_code=403)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    # Blocks DNS rebinding against a localhost-only app.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    def form_page(request: Request, values: dict, errors: list[str], status: int = 200):
        return templates.TemplateResponse(request, "new.html", {
            "departments": policy.departments, "values": values, "errors": errors}, status_code=status)

    @app.get("/")
    def dashboard(request: Request):
        rows = db.list_all(db_path)
        counts = Counter(r["assessment"]["outcome"] for r in rows)
        return templates.TemplateResponse(request, "dashboard.html", {
            "rows": rows, "outcomes": [o.value for o in Outcome], "counts": counts})

    @app.get("/new")
    def new(request: Request):
        return form_page(request, {}, [])

    @app.post("/requests")
    async def create(request: Request):
        form = await request.form()
        values = {name: str(form.get(name, "")) for name in FIELDS}
        try:
            software = SoftwareRequest.model_validate(values)
        except ValidationError as error:
            messages = [f"{'.'.join(map(str, e['loc'])) or 'request'}: {e['msg']}" for e in error.errors()]
            return form_page(request, values, messages, status=422)
        if software.department not in policy.departments:
            return form_page(request, values, ["department: choose one from the list"], status=422)
        # Network checks can be slow; keep them off the event loop.
        result = await run_in_threadpool(assess, software, policy, catalog)
        request_id = db.save(db_path, software, result)
        return RedirectResponse(f"/requests/{request_id}", status_code=303)

    @app.get("/requests/{request_id}")
    def detail(request: Request, request_id: int):
        row = db.get(db_path, request_id) if 0 < request_id < 2**63 else None
        if row is None:
            raise HTTPException(404, "Request not found")
        return templates.TemplateResponse(request, "detail.html", {"row": row})

    return app
