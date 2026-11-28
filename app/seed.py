"""Run the nine test scenarios through the same pipeline as real requests."""
import yaml

from . import db
from .config import DATA_DIR, Policy, Tool
from .models import SoftwareRequest
from .service import assess


def seed(db_path: str, policy: Policy, catalog: list[Tool]) -> None:
    with open(DATA_DIR / "scenarios.yaml", encoding="utf-8") as handle:
        for item in yaml.safe_load(handle):
            request = SoftwareRequest.model_validate(item)
            result = assess(request, policy, catalog)
            db.save(db_path, request, result)
            print(f"  {request.requester}: {request.tool_name} -> {result.outcome.value}", flush=True)
