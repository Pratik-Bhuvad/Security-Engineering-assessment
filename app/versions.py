"""Version parsing and the choice of which version to assess."""
import re

NUMERIC = re.compile(r"[0-9]+(\.[0-9]+)*")


def clean(version: str) -> str:
    """'4.99.0,245822' -> '4.99.0'. Returns '' if there is no numeric version."""
    match = NUMERIC.match((version or "").split(",")[0].strip())
    return match.group(0) if match else ""


def parts(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in version.split(".")) if version else ()


def target(requested: str, current: str) -> tuple[str, str]:
    """Return (version to assess, assumption made). ('', reason) if unknown."""
    if requested == "latest":
        if not current:
            return "", "the current release is unknown"
        return current, ""
    missing = len(parts(current)) - len(parts(requested))
    if missing > 0:
        padded = requested + ".0" * missing
        return padded, f"'{requested}' is incomplete, so it was assessed as {padded}, the oldest build"
    return requested, ""
