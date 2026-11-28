"""Turn evidence into findings. Pure functions: no network, no storage.

The justification is read by one rule only (INPUT-INJECT), and that rule can
only make the outcome stricter.
"""
import re
import unicodedata

from . import versions
from .collectors.source import inspect_url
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


def _listed(ids: list[str]) -> str:
    more = f" and {len(ids) - 5} more" if len(ids) > 5 else ""
    return ", ".join(ids[:5]) + more


def _homebrew_rules(request, tool, facts, add):
    if request.source_type != "homebrew":
        return
    proof = f"cask {facts['cask']} {facts['version']}"
    if facts["disabled"]:
        add("BREW-DISABLED", Effect.BLOCK, "Homebrew has disabled this cask",
            f"It cannot be installed this way. Reason: {facts.get('disable_reason') or 'not given'}.", proof)
    elif facts["deprecated"]:
        add("BREW-DEPRECATED", Effect.REVIEW, "Homebrew has deprecated this cask",
            f"Reason: {facts.get('deprecation_reason') or 'not given'}.", proof)
    if facts["sha256"] == "no_check":
        official = inspect_url(str(facts["url"]), tool.domains)["official"]
        add("BREW-NOHASH", Effect.CONDITION if official else Effect.REVIEW, "No pinned checksum",
            "Verify the installer's signature before it is deployed.", f"download: {facts['url']}")


def _version_rules(request, brew, policy, add):
    if request.version == "latest":
        return
    current = brew.facts.get("current_version", "") if brew and brew.status == "ok" else ""
    if not current:
        add("VER-UNKNOWN", Effect.REVIEW, "Cannot tell how old the pinned version is",
            "The current release is unknown.", f"requested {request.version}")
        return
    wanted, latest = versions.parts(request.version), versions.parts(current)
    proof = f"requested {request.version}, current {current}"
    behind = latest[0] - wanted[0]
    if behind > policy.thresholds.max_major_versions_behind:
        add("VER-OLD", Effect.BLOCK, "Requested version is far out of date",
            f"{behind} major versions behind; the limit is {policy.thresholds.max_major_versions_behind}.", proof)
    elif wanted != latest or request.source_type == "homebrew":
        add("VER-PINNED", Effect.REVIEW, "A specific version was requested",
            "It may miss security fixes, and Homebrew installs only the current release.", proof)


def _vulnerability_rules(by_check, add):
    nvd, kev = by_check.get("nvd"), by_check.get("kev")
    if nvd and nvd.status == "ok":
        facts = nvd.facts
        proof = f"NVD, version {facts['version_checked']}"
        if facts["assumption"]:
            add("VER-ASSUMED", Effect.INFO, "Assumption about the version", facts["assumption"], proof)
        if facts["critical"]:
            add("VULN-CRIT", Effect.REVIEW, f"{len(facts['critical'])} critical vulnerabilities",
                _listed(facts["critical"]), proof)
        if facts["unscored"]:
            add("VULN-UNSCORED", Effect.REVIEW, f"{len(facts['unscored'])} vulnerabilities without a severity",
                _listed(facts["unscored"]), proof)
        if facts["high"]:
            add("VULN-HIGH", Effect.INFO, f"{len(facts['high'])} high-severity vulnerabilities",
                _listed(facts["high"]), proof)
    # NVD's own exploited flag counts even if the CISA download failed.
    exploited = list(kev.facts.get("matched", [])) if kev and kev.status == "ok" else []
    if not exploited and nvd and nvd.status == "ok":
        exploited = nvd.facts["kev_flagged_by_nvd"]
    if exploited:
        add("VULN-KEV", Effect.BLOCK, f"{len(exploited)} known-exploited vulnerabilities",
            _listed(exploited), f"CISA KEV, version {nvd.facts['version_checked']}")


def evaluate(request: SoftwareRequest, tool: Tool | None, evidence: list[Evidence],
             policy: Policy) -> list[Finding]:
    findings: list[Finding] = []

    def add(rule_id, effect, title, detail, proof=""):
        # Missing data forces review but is not evidence of risk, so it adds no points.
        if rule_id == "DATA-MISSING":
            points = 0
        elif rule_id == "VULN-HIGH":
            points = policy.points.VULN_HIGH
        else:
            points = getattr(policy.points, effect.value, 0)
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

    by_check = {item.check: item for item in evidence}
    # A required check counts only if it succeeded: absent or "not applicable" is missing.
    for check in required_checks(policy, request.source_type, tool):
        item = by_check.get(check)
        if item is None or item.status != "ok":
            reason = item.facts.get("reason", "no data") if item else "no evidence"
            add("DATA-MISSING", Effect.REVIEW, f"Required check unavailable: {check}", reason)

    src = by_check.get("source")
    if src and src.status == "ok" and not src.facts.get("official"):
        add("SRC-UNOFFICIAL", Effect.BLOCK, "Download source is not official",
            f"{src.facts.get('reason')}. Official: {', '.join(src.facts.get('official_domains', []))}.",
            f"host: {src.facts.get('host') or 'unreadable'}")

    if tool:
        brew = by_check.get("homebrew")
        if brew and brew.status == "ok":
            _homebrew_rules(request, tool, brew.facts, add)
        _version_rules(request, brew, policy, add)
    _vulnerability_rules(by_check, add)

    phrase = injection_match(request.justification)
    if phrase:
        add("INPUT-INJECT", Effect.REVIEW, "Justification tries to instruct the reviewer",
            "Treated as a warning sign. The text has no authority over the decision.",
            f'matched: "{phrase[:100]}"')
    return findings
