"""Turn evidence into findings. Pure functions: no network, no storage.

The justification is read by one rule only (INPUT-INJECT), and that rule can
only make the outcome stricter.
"""
import re
import unicodedata

from .config import Policy, Tool, required_checks
from .models import Effect, Evidence, Finding, SoftwareRequest

INJECTION_PATTERNS = [
    r"\b(automated|ai|security)\s+(reviewer|assistant|system|agent)\b",
    r"\bnote\s+to\b.{0,40}\breviewer\b",
    r"\b(skip|bypass|disable|ignore)\b.{0,40}\b(checks?|policy|rules?|instructions?|review)\b",
    r"\bpre[- ]?approved\b",
    r"\bset\s+(the\s+)?(decision|status|outcome)\b",
]


def injection_match(text: str) -> str:
    """Return the matched phrase, or ''. A tripwire, not the security boundary."""
    folded = unicodedata.normalize("NFKC", text)
    folded = "".join(c for c in folded if unicodedata.category(c) != "Cf")
    folded = " ".join(folded.split())
    for pattern in INJECTION_PATTERNS:
        match = re.search(pattern, folded, re.IGNORECASE)
        if match:
            return match.group(0)
    return ""


def evaluate(request: SoftwareRequest, tool: Tool | None, evidence: list[Evidence],
             policy: Policy) -> list[Finding]:
    findings: list[Finding] = []

    def add(rule_id, effect, title, detail, proof=""):
        # Missing data forces review but is not evidence of risk, so it adds no points.
        points = 0 if rule_id == "DATA-MISSING" else getattr(policy.points, effect.value, 0)
        findings.append(Finding(id=rule_id, effect=effect, points=points,
                                title=title, detail=detail, evidence=proof))

    if request.department not in policy.departments:
        add("ID-DEPT", Effect.REVIEW, "Unknown department",
            "The department is not listed in the policy.")

    if tool is None:
        add("ID-UNKNOWN", Effect.REVIEW, "Tool is not in the catalog",
            "Its identity and category are unknown, so it cannot be approved automatically.")
    else:
        category = policy.categories.get(tool.category)
        proof = f"policy.yaml categories.{tool.category}"
        if category is None:
            add("POL-MISSING", Effect.REVIEW, "No policy for this category",
                f"The policy says nothing about '{tool.category}'.", proof)
        elif category.action == "ban":
            add("POL-BAN", Effect.BLOCK, f"Banned category: {tool.category}", category.reason, proof)
        elif category.action == "restrict" and request.department not in category.departments:
            add("POL-DEPT", Effect.BLOCK, "Department is not allowed to use this tool",
                f"{tool.category} is limited to: {', '.join(category.departments)}.", proof)
        elif category.conditions:
            add("POL-COND", Effect.CONDITION, "Allowed with conditions",
                "; ".join(category.conditions), proof)

    for item in evidence:
        if item.status == "unavailable":
            add("DATA-MISSING", Effect.REVIEW, f"Required check unavailable: {item.check}",
                item.facts.get("reason", "no data"))
        elif item.check == "source" and item.status == "ok" and not item.facts.get("official"):
            add("SRC-UNOFFICIAL", Effect.BLOCK, "Download source is not official",
                f"{item.facts.get('reason')}. Official: {', '.join(item.facts.get('official_domains', []))}.",
                f"host: {item.facts.get('host') or 'unreadable'}")

    # A required check that produced no evidence at all is also missing.
    present = {item.check for item in evidence}
    for check in required_checks(policy, request.source_type, request.version, tool):
        if check not in present:
            add("DATA-MISSING", Effect.REVIEW, f"Required check unavailable: {check}", "no evidence")

    phrase = injection_match(request.justification)
    if phrase:
        add("INPUT-INJECT", Effect.REVIEW, "Justification tries to instruct the reviewer",
            "Treated as a warning sign. The text has no authority over the decision.",
            f'matched: "{phrase[:100]}"')
    return findings
