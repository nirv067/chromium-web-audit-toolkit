from __future__ import annotations

import re
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Limits(Model):
    pages: int = Field(default=5, ge=1, le=500)
    journeys: int = Field(default=3, ge=1, le=50)
    steps: int = Field(default=50, ge=1, le=2000)
    active_minutes: int = Field(default=15, ge=1, le=300)
    sitemap_depth: int = Field(default=2, ge=0, le=5)
    sitemap_fetches: int = Field(default=10, ge=1, le=50)
    max_path_depth: int = Field(default=8, ge=1, le=32)


class Action(Model):
    action: Literal["navigate", "click", "double_click", "hover", "fill", "press_key", "wait", "drag", "scroll"]
    target: str = Field(default="", max_length=2048)
    value: str = Field(default="", max_length=4096)


class Assertion(Model):
    id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,80}$")
    kind: Literal["text_present", "text_absent", "element_visible", "element_absent", "url_contains"]
    expected: str = Field(max_length=2048)


class Journey(Model):
    id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,80}$")
    title: str = Field(max_length=200)
    steps: list[Action] = Field(default_factory=list, max_length=100)
    assertions: list[Assertion] = Field(default_factory=list)
    cleanup: list[Action] = Field(default_factory=list)
    changes_application_data: bool = False

    @model_validator(mode="after")
    def has_cleanup(self):
        mutating = self.changes_application_data or any(
            action.action == "fill"
            or (action.action == "press_key" and action.value.lower() in {"enter", "return"})
            or re.search(r"""["']\s*(?:submit|save|delete|remove|purchase|checkout|confirm|send|create|update|subscribe|register)\s*["']""", action.target, re.I)
            for action in self.steps
        )
        if mutating and not self.cleanup:
            raise ValueError("Journeys with form input or potentially mutating actions require explicit cleanup steps")
        ids = [a.id for a in self.assertions]
        if len(ids) != len(set(ids)):
            raise ValueError("Assertion IDs must be unique in each journey")
        return self


class AuditSpec(Model):
    url: str = Field(max_length=4096)
    goals: list[str] = Field(default_factory=list, max_length=30)
    journeys: list[Journey] = Field(default_factory=list, max_length=50)
    limits: Limits = Field(default_factory=Limits)
    viewports: list[tuple[int, int]] = Field(default_factory=lambda: [(1440, 900), (768, 1024), (390, 844)])
    account_role: str = Field(default="unspecified", max_length=100)
    roles: list[str] = Field(default_factory=list, max_length=20)
    requires_authentication: bool = False
    crawl_sitemap: bool = True
    network_profile: Literal["broadband", "4g_fast", "4g_slow", "3g", "offline"] = "broadband"
    baseline_run_id: str | None = None
    allow_private_network: bool = False

    @field_validator("url")
    @classmethod
    def valid_url(cls, value):
        u = urlsplit(value)
        if u.scheme not in {"https", "http"} or not u.hostname or u.username or u.password:
            raise ValueError("Use an http(s) URL without embedded credentials")
        u.port  # raises ValueError for an out-of-range or non-numeric port
        return value

    @field_validator("goals")
    @classmethod
    def bounded_goals(cls, value):
        if any(len(goal) > 1000 for goal in value):
            raise ValueError("Each goal must be at most 1000 characters")
        return value

    @field_validator("viewports")
    @classmethod
    def valid_viewports(cls, value):
        if not value or len(value) > 5 or any(not (240 <= w <= 3840 and 240 <= h <= 3840) for w, h in value):
            raise ValueError("Provide 1–5 viewports with dimensions between 240 and 3840")
        if len(value) != len(set(value)):
            raise ValueError("Viewports must be unique")
        return value

    @model_validator(mode="after")
    def bounded_journeys(self):
        ids = [j.id for j in self.journeys]
        if len(ids) != len(set(ids)) or len(ids) > self.limits.journeys:
            raise ValueError("Journey IDs must be unique and within the journey limit")
        return self


class Finding(Model):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(max_length=4000)
    claim_type: Literal["observation", "inference", "recommendation"]
    severity: Literal["critical", "high", "medium", "low", "info"]
    confidence: Literal["high", "medium", "low"]
    evidence_ids: list[str] = Field(min_length=1, max_length=50)
    expected_result: str = Field(max_length=2000)
    actual_result: str = Field(max_length=2000)
    recommendation: str = Field(max_length=2000)
    check_key: str = Field(min_length=1, max_length=200)
    journey_id: str | None = None
    reproduction_steps: list[str] = Field(default_factory=list, max_length=50)
    selector: str = Field(default="", max_length=2048)
    verification_status: Literal["observed", "needs_review"] = "needs_review"
