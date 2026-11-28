"""Current release and health of a Homebrew cask. Only the catalog token is sent."""
from urllib.parse import quote

from .. import versions
from ..config import Policy, Tool
from ..models import Evidence, SoftwareRequest
from . import http

KEYS = ["version", "url", "sha256", "homepage", "deprecated", "disabled"]


def collect(request: SoftwareRequest, tool: Tool | None, policy: Policy, so_far: dict) -> Evidence:
    if tool is None or not tool.cask:
        return Evidence(check="homebrew", status="unavailable",
                        facts={"reason": "no Homebrew cask is known for this tool"})
    url = f"https://formulae.brew.sh/api/cask/{quote(tool.cask)}.json"
    data, fetched_at = http.get_json(url, policy.cache_ttl_hours)
    missing = [k for k in KEYS if k not in data]
    if missing or data.get("token") != tool.cask:
        raise http.FetchError(f"unexpected cask data (missing: {', '.join(missing) or 'token mismatch'})")
    if not all(isinstance(data[k], bool) for k in ("deprecated", "disabled")):
        raise http.FetchError("unexpected cask status fields")
    facts = {k: data[k] for k in KEYS}
    facts.update(cask=tool.cask, current_version=versions.clean(str(data["version"])),
                 deprecation_reason=data.get("deprecation_reason"),
                 disable_reason=data.get("disable_reason"))
    return Evidence(check="homebrew", status="ok", facts=facts, source_url=url, fetched_at=fetched_at)
