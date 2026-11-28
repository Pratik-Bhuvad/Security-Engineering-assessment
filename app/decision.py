"""Findings to outcome. Precedence decides; the score only explains or tightens."""
from .config import Policy
from .models import Effect, Finding, Outcome

ORDER = {Effect.BLOCK: 0, Effect.REVIEW: 1, Effect.CONDITION: 2, Effect.INFO: 3}


def score_of(findings: list[Finding]) -> int:
    return min(100, sum(f.points for f in findings))


def decide(findings: list[Finding], policy: Policy) -> Outcome:
    effects = {f.effect for f in findings}
    if Effect.BLOCK in effects:
        return Outcome.REJECTED
    if Effect.REVIEW in effects or score_of(findings) >= policy.thresholds.review_score:
        return Outcome.NEEDS_REVIEW
    if Effect.CONDITION in effects:
        return Outcome.APPROVED_WITH_CONDITIONS
    return Outcome.APPROVED


def summarise(outcome: Outcome, findings: list[Finding]) -> str:
    if not findings:
        return "All required checks completed and no rule was triggered."
    if all(f.effect == Effect.INFO for f in findings) and outcome == Outcome.APPROVED:
        return f"Approved with notes: {'; '.join(f.title for f in findings)}."
    ranked = sorted(findings, key=lambda f: ORDER[f.effect])
    top = [f.title for f in ranked if f.effect == ranked[0].effect]
    prefix = {Outcome.REJECTED: "Rejected", Outcome.NEEDS_REVIEW: "A human must decide",
              Outcome.APPROVED_WITH_CONDITIONS: "Approved with conditions",
              Outcome.APPROVED: "Approved"}[outcome]
    return f"{prefix}: {'; '.join(dict.fromkeys(top))}."
