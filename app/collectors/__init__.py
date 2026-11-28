"""Evidence collectors.

A required check with no collector, or whose collector raises, is reported as
'unavailable'. It is never treated as a pass.
"""
import logging
from datetime import datetime, timezone

from ..config import Policy, Tool, required_checks
from ..models import Evidence, SoftwareRequest
from . import homebrew, http, kev, nvd, source

COLLECTORS = {"homebrew": homebrew.collect, "source": source.collect,
              "nvd": nvd.collect, "kev": kev.collect}
RUN_ORDER = list(COLLECTORS)  # later collectors read earlier results


def collect_all(request: SoftwareRequest, tool: Tool | None, policy: Policy) -> list[Evidence]:
    wanted = required_checks(policy, request.source_type, tool)
    results: dict[str, Evidence] = {}
    for check in sorted(wanted, key=lambda c: RUN_ORDER.index(c) if c in RUN_ORDER else len(RUN_ORDER)):
        collector = COLLECTORS.get(check)
        try:
            if collector is None:
                evidence = Evidence(check=check, status="unavailable", facts={"reason": "no collector"})
            else:
                evidence = collector(request, tool, policy, results)
        except http.FetchError as error:
            evidence = Evidence(check=check, status="unavailable", facts={"reason": str(error)})
        except Exception as error:  # fail safe: any failure means "unknown"
            logging.warning("collector %s failed: %r", check, error)
            evidence = Evidence(check=check, status="unavailable",
                                facts={"reason": f"unreadable response ({type(error).__name__})"})
        if not evidence.fetched_at:  # cached evidence keeps its original time
            evidence.fetched_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        results[check] = evidence
    return list(results.values())
