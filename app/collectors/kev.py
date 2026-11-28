"""Which of the matched CVEs are known to be exploited (CISA KEV). Nothing about us is sent."""
from ..config import Policy, Tool
from ..models import Evidence, SoftwareRequest
from . import http

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MINIMUM_ENTRIES = 500  # the real catalogue is far larger; fewer means a broken download


def collect(request: SoftwareRequest, tool: Tool | None, policy: Policy, so_far: dict) -> Evidence:
    nvd = so_far.get("nvd")
    if not nvd or nvd.status != "ok":
        return Evidence(check="kev", status="unavailable",
                        facts={"reason": "needs the NVD result to know which CVEs apply"})
    data, fetched_at = http.get_json(URL, policy.cache_ttl_hours)
    catalogue = {item["cveID"] for item in data["vulnerabilities"]}
    if len(catalogue) < MINIMUM_ENTRIES:
        raise http.FetchError("KEV catalogue looks incomplete")
    matched = [i for i in nvd.facts["cve_ids"] if i in catalogue or i in nvd.facts["kev_flagged_by_nvd"]]
    return Evidence(check="kev", status="ok", source_url=URL, fetched_at=fetched_at,
                    facts={"matched": matched, "catalogue_entries": len(catalogue)})
