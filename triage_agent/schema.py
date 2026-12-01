"""Structured output the agent must return. Anything that does not validate is rejected."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class Technique(BaseModel):
    id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$", description="MITRE ATT&CK technique ID")
    name: str


class TriageReport(BaseModel):
    alert_id: str
    verdict: Literal["true_positive", "benign", "needs_escalation"]
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float = Field(ge=0, le=1)
    summary: str = Field(min_length=20, max_length=1200, description="What happened, in plain words")
    iocs: list[str] = Field(default_factory=list)
    attack_techniques: list[Technique] = Field(default_factory=list)
    recommended_actions: list[str] = Field(min_length=1)
    injection_detected: bool = False
    guardrail_notes: list[str] = Field(default_factory=list)
