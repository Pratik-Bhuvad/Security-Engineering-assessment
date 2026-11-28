"""Map a typed tool name to a known identity. Exact match only, no fuzzy guessing."""
from .config import Tool


def _normalise(name: str) -> str:
    return " ".join(name.lower().split())


def resolve(name: str, catalog: list[Tool]) -> Tool | None:
    wanted = _normalise(name)
    for tool in catalog:
        if wanted in {_normalise(n) for n in [tool.name, *tool.aliases]}:
            return tool
    return None
