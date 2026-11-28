"""Check a download URL against official domains. The URL is parsed, never fetched."""
from urllib.parse import urlsplit

from ..config import Policy, Tool
from ..models import Evidence, SoftwareRequest


def _matches(host: str, path: str, entry: str) -> bool:
    """Exact host. User-content subdomains such as drive.google.com must not inherit trust."""
    wanted, _, prefix = entry.partition("/")
    if host != wanted:
        return False
    if not prefix:
        return True
    if "%" in path or ".." in path:  # could resolve outside the prefix
        return False
    return path == f"/{prefix}" or path.startswith(f"/{prefix}/")


def inspect_url(url: str, domains: list[str]) -> dict:
    # Backslashes, spaces and non-ASCII are read differently by different parsers.
    if "\\" in url or not url.isascii() or any(c <= " " for c in url):
        return {"official": False, "host": "", "reason": "URL contains unsafe characters"}
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
        path = parts.path
    except ValueError:
        return {"official": False, "host": "", "reason": "URL cannot be parsed"}
    if parts.scheme != "https":
        reason = "not https"
    elif "@" in parts.netloc:
        reason = "URL contains user information"
    elif port not in (None, 443):
        reason = "unusual port"
    elif not any(_matches(host, path, entry) for entry in domains):
        reason = "host or path is not an official download location"
    else:
        return {"official": True, "host": host, "reason": "matches an official download location"}
    return {"official": False, "host": host, "reason": reason}


def collect(request: SoftwareRequest, tool: Tool | None, policy: Policy, so_far: dict) -> Evidence:
    if tool is None:
        return Evidence(check="source", status="unavailable",
                        facts={"reason": "no known official domain for this tool"})
    facts = inspect_url(request.source_url, tool.domains)
    facts["official_domains"] = tool.domains
    return Evidence(check="source", status="ok", facts=facts)
