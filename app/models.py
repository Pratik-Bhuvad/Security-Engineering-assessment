"""Data types. Everything in SoftwareRequest is untrusted input."""
import re
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

TOOL_NAME = re.compile(r"[A-Za-z0-9 .+_-]{1,64}")
VERSION = re.compile(r"latest|[0-9]{1,6}(\.[0-9]{1,6}){0,3}")


class Effect(str, Enum):
    BLOCK = "BLOCK"
    REVIEW = "REVIEW"
    CONDITION = "CONDITION"
    INFO = "INFO"


class Outcome(str, Enum):
    APPROVED = "APPROVED"
    APPROVED_WITH_CONDITIONS = "APPROVED_WITH_CONDITIONS"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    REJECTED = "REJECTED"


class SoftwareRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    requester: str = Field(min_length=1, max_length=80)
    department: str = Field(min_length=1, max_length=40)
    tool_name: str
    source_type: Literal["homebrew", "url"]
    source_url: str = Field(default="", max_length=500)
    version: str = "latest"
    justification: str = Field(min_length=1, max_length=1000)

    @field_validator("tool_name")
    @classmethod
    def check_tool_name(cls, value: str) -> str:
        if not TOOL_NAME.fullmatch(value):
            raise ValueError("use 1-64 letters, digits, spaces or . + _ -")
        return value

    @field_validator("version")
    @classmethod
    def check_version(cls, value: str) -> str:
        value = value.lower()
        if not VERSION.fullmatch(value):
            raise ValueError("use 'latest' or a number such as 114 or 114.0.5735.90")
        return value

    @model_validator(mode="after")
    def check_source(self):
        if self.source_type == "url" and not self.source_url:
            raise ValueError("a download URL is required when the source is a URL")
        if self.source_type == "homebrew":
            self.source_url = ""
        return self


class Evidence(BaseModel):
    check: str
    status: Literal["ok", "unavailable", "not_applicable"]
    facts: dict = Field(default_factory=dict)
    source_url: str = ""
    fetched_at: str = ""


class Finding(BaseModel):
    id: str
    effect: Effect
    points: int = 0
    title: str
    detail: str
    evidence: str = ""


class Assessment(BaseModel):
    outcome: Outcome
    score: int
    summary: str
    findings: list[Finding]
    evidence: list[Evidence]
    conditions: list[str] = Field(default_factory=list)
    alternative: str = ""
    policy_version: str
