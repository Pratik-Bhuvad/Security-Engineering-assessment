"""Published vulnerabilities for one product version. Only the CPE and version are sent."""
import re
from urllib.parse import quote

from .. import versions
from ..config import Policy, Tool
from ..models import Evidence, SoftwareRequest
from . import http

BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
PAGE = 2000
MAX_PAGES = 5


def _score(cve: dict) -> float | None:
    scores = [m["cvssData"]["baseScore"]
              for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
              for m in cve.get("metrics", {}).get(key, [])]
    return max(scores) if scores else None  # highest wins: err on the side of caution


def _unavailable(reason: str) -> Evidence:
    return Evidence(check="nvd", status="unavailable", facts={"reason": reason})


def collect(request: SoftwareRequest, tool: Tool | None, policy: Policy, so_far: dict) -> Evidence:
    if tool is None or not tool.cpe:
        return _unavailable("no CPE identifier is known for this tool")
    brew = so_far.get("homebrew")
    current = brew.facts.get("current_version", "") if brew and brew.status == "ok" else ""
    version, assumption = versions.target(request.version, current)
    if not version:
        return _unavailable(f"cannot choose a version to check: {assumption}")
    if request.source_type == "url" and request.version == "latest":
        assumption = f"the download's real version is unknown; assessed the current release {version}"

    cpe = f"cpe:2.3:a:{tool.cpe}"
    url = f"{BASE}?cpeName={quote(f'{cpe}:{version}:*:*:*:*:*:*:*', safe='')}&isVulnerable"
    cves, start, fetched_at = {}, 0, ""
    for _ in range(MAX_PAGES):
        data, fetched_at = http.get_json(f"{url}&resultsPerPage={PAGE}&startIndex={start}",
                                         policy.cache_ttl_hours)
        total, items = data["totalResults"], data["vulnerabilities"]
        for item in items:
            cve = item["cve"]
            if cve.get("vulnStatus") == "Rejected" or not CVE_ID.fullmatch(cve["id"]):
                continue
            cves[cve["id"]] = {"score": _score(cve), "kev": "cisaExploitAdd" in cve}
        start += len(items)
        if start >= total:
            break
        if not items:
            raise http.FetchError("NVD paging stopped early")
    else:
        raise http.FetchError("too many results to read completely")

    if not cves:
        # No hits can also mean a wrong product name. Check the product exists at all.
        data, _ = http.get_json(f"{BASE}?virtualMatchString={quote(cpe, safe='')}&resultsPerPage=1",
                                policy.cache_ttl_hours)
        if not data["totalResults"]:
            return _unavailable("NVD has no records for this product name, so 'no CVEs' proves nothing")

    ranked = sorted(cves, key=lambda i: (not cves[i]["kev"], -(cves[i]["score"] or 0), i))
    scored = {i: c["score"] for i, c in cves.items() if c["score"] is not None}
    facts = {
        "version_checked": version,
        "assumption": assumption,
        "total": len(cves),
        "critical": [i for i in ranked if scored.get(i, 0) >= 9.0],
        "high": [i for i in ranked if 7.0 <= scored.get(i, 0) < 9.0],
        "unscored": [i for i in ranked if i not in scored],
        "kev_flagged_by_nvd": [i for i in ranked if cves[i]["kev"]],
        "cve_ids": ranked,
    }
    return Evidence(check="nvd", status="ok", facts=facts, source_url=url, fetched_at=fetched_at)
