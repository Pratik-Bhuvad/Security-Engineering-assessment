"""The assessment pipeline."""
import logging

from . import identity
from .collectors import collect_all
from .config import Policy, Tool
from .decision import ORDER, decide, score_of, summarise
from .models import Assessment, Effect, Finding, Outcome, SoftwareRequest
from .rules import evaluate


def assess(request: SoftwareRequest, policy: Policy, catalog: list[Tool]) -> Assessment:
    try:
        tool = identity.resolve(request.tool_name, catalog)
        evidence = collect_all(request, tool, policy)
        findings = sorted(evaluate(request, tool, evidence, policy), key=lambda f: ORDER[f.effect])
        outcome = decide(findings, policy)
        category = policy.categories.get(tool.category) if tool else None
        return Assessment(
            outcome=outcome,
            score=score_of(findings),
            summary=summarise(outcome, findings),
            findings=findings,
            evidence=evidence,
            conditions=category.conditions if category and outcome == Outcome.APPROVED_WITH_CONDITIONS else [],
            alternative=category.alternative if category and outcome == Outcome.REJECTED else "",
            policy_version=policy.version,
        )
    except Exception:
        logging.exception("assessment failed")
        error = Finding(id="ENGINE-ERROR", effect=Effect.REVIEW, points=policy.points.REVIEW,
                        title="Assessment failed", detail="An internal error stopped the checks.")
        return Assessment(outcome=Outcome.NEEDS_REVIEW, score=error.points,
                          summary="A human must decide: assessment failed.",
                          findings=[error], evidence=[], policy_version=policy.version)
