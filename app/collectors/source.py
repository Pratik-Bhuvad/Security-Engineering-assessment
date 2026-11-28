"""Check a download URL against official domains. The URL is parsed, never fetched."""
from urllib.parse import urlsplit

from ..config import Tool
from ..models import Evidence, SoftwareRequest


def inspect_url(url: str, domains: list[str]) -> dict:
    # Backslashes, spaces and non-ASCII are read differently by different parsers.
    if "\\" in url or not url.isascii() or any(c <= " " for c in url):
        return {"official": False, "host": "", "reason": "URL contains unsafe characters"}
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
    except ValueError:
        return {"official": False, "host": "", "reason": "URL cannot be parsed"}
    if parts.scheme != "https":
        reason = "not https"
    elif "@" in parts.netloc:
        reason = "URL contains user information"
    elif port not in (None, 443):
        reason = "unusual port"
    elif not any(host == d or host.endswith("." + d) for d in domains):
        reason = "host is not an official domain"
    else:
        return {"official": True, "host": host, "reason": "host matches an official domain"}
    return {"official": False, "host": host, "reason": reason}


def collect(request: SoftwareRequest, tool: Tool | None) -> Evidence:
    if tool is None:
        return Evidence(check="source", status="unavailable",
                        facts={"reason": "no known official domain for this tool"})
    facts = inspect_url(request.source_url, tool.domains)
    facts["official_domains"] = tool.domains
    return Evidence(check="source", status="ok", facts=facts)
