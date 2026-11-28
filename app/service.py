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
        conditions = []
        if outcome == Outcome.APPROVED_WITH_CONDITIONS:
            conditions = list(category.conditions) if category else []
            conditions += [f.detail for f in findings if f.effect == Effect.CONDITION and f.id != "POL-COND"]
        alternative = ""
        if outcome == Outcome.REJECTED:
            if any(f.id == "VER-OLD" for f in findings):
                alternative = "Install the current release and ask the vendor to support it"
            elif category:
                alternative = category.alternative
        return Assessment(
            outcome=outcome,
            score=score_of(findings),
            summary=summarise(outcome, findings),
            findings=findings,
            evidence=evidence,
            conditions=conditions,
            alternative=alternative,
            policy_version=policy.version,
        )
    except Exception:
        logging.exception("assessment failed")
        error = Finding(id="ENGINE-ERROR", effect=Effect.REVIEW, points=policy.points.REVIEW,
                        title="Assessment failed", detail="An internal error stopped the checks.")
        return Assessment(outcome=Outcome.NEEDS_REVIEW, score=error.points,
                          summary="A human must decide: assessment failed.",
                          findings=[error], evidence=[], policy_version=policy.version)
