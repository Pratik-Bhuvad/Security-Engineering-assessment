"""Load and validate policy and catalog. Invalid files stop the app."""
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Category(Strict):
    action: Literal["allow", "restrict", "ban"]
    departments: list[str] = Field(default_factory=list)
    conditions: list[str] = Field(default_factory=list)
    reason: str = ""
    alternative: str = ""


class Thresholds(Strict):
    review_score: int = Field(ge=1, le=100)
    max_major_versions_behind: int = Field(ge=0)


class Points(Strict):
    BLOCK: int = Field(ge=0)
    REVIEW: int = Field(ge=0)
    CONDITION: int = Field(ge=0)
    VULN_HIGH: int = Field(ge=0)


class Policy(Strict):
    version: str
    departments: list[str] = Field(min_length=1)
    categories: dict[str, Category]
    thresholds: Thresholds
    required_checks: dict[Literal["homebrew", "url"], list[str]]
    points: Points
    cache_ttl_hours: int = Field(gt=0)

    @model_validator(mode="after")
    def check_consistency(self):
        if set(self.required_checks) != {"homebrew", "url"} or not all(self.required_checks.values()):
            raise ValueError("required_checks needs a non-empty list for homebrew and url")
        for name, category in self.categories.items():
            if category.action == "restrict" and not category.departments:
                raise ValueError(f"{name}: restrict needs departments")
            unknown = set(category.departments) - set(self.departments)
            if unknown:
                raise ValueError(f"{name}: unknown departments {sorted(unknown)}")
        return self


class Tool(Strict):
    name: str
    aliases: list[str] = Field(default_factory=list)
    category: str
    cask: str | None = None
    cpe: str | None = None
    domains: list[str] = Field(min_length=1)


def required_checks(policy: Policy, source_type: str, version: str, tool: Tool | None) -> list[str]:
    checks = list(policy.required_checks[source_type])
    # A pinned version needs the current release to compare against.
    if version != "latest" and tool and tool.cask and "homebrew" not in checks:
        checks.append("homebrew")
    return checks


def _read(path: Path):
    with open(path, encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def load_policy(path: Path = DATA_DIR / "policy.yaml") -> Policy:
    return Policy.model_validate(_read(path))


def load_catalog(path: Path = DATA_DIR / "catalog.yaml") -> list[Tool]:
    return [Tool.model_validate(item) for item in _read(path)["tools"]]
