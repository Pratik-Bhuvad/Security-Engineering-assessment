"""Evidence collectors.

A required check with no collector, or whose collector raises, is reported as
'unavailable'. It is never treated as a pass.
"""
from datetime import datetime, timezone

from ..config import Policy, Tool, required_checks
from ..models import Evidence, SoftwareRequest
from . import source

COLLECTORS = {"source": source.collect}


def collect_all(request: SoftwareRequest, tool: Tool | None, policy: Policy) -> list[Evidence]:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    results = []
    for check in required_checks(policy, request.source_type, request.version, tool):
        collector = COLLECTORS.get(check)
        try:
            if collector is None:
                evidence = Evidence(check=check, status="unavailable",
                                    facts={"reason": "collector not implemented yet"})
            else:
                evidence = collector(request, tool)
        except Exception as error:  # fail safe: any failure means "unknown"
            evidence = Evidence(check=check, status="unavailable",
                                facts={"reason": type(error).__name__})
        evidence.fetched_at = now
        results.append(evidence)
    return results
