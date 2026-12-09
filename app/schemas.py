"""Pydantic data schemas for log normalization, investigation tools, and reports."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, Field


SeverityLevel = Literal["Low", "Medium", "High", "Critical"]
ObservationType = Literal["confirmed", "suspected"]
InvestigationStatus = Literal["queued", "running", "completed", "incomplete", "failed"]
ReviewDecision = Literal["pending_review", "approved", "needs_followup", "rejected"]


class NormalizedLogEvent(BaseModel):
    """Normalized security log entry preserving original event ID for traceability."""

    event_id: str
    original_event_id: str | None = None
    timestamp: datetime
    source_ip: str
    destination_ip: str | None = None
    username: str | None = None
    event_type: str
    action: str
    status: str
    message: str
    source_format: Literal["csv", "json", "text"] = "json"
    prompt_injection_flagged: bool = False


class ToolExecutionRecord(BaseModel):
    """Structured record of an actual tool invocation performed by the agent."""

    step: int
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    status: Literal["success", "error"]
    duration_ms: float
    summary: str
    result_preview: dict[str, Any] = Field(default_factory=dict)


class DetectedIncident(BaseModel):
    """A security incident or suspicious pattern identified during investigation."""

    incident_id: str
    title: str
    category: str
    severity: SeverityLevel
    observation_type: ObservationType
    confidence: float = Field(ge=0.0, le=1.0)
    risk_score: int = Field(ge=0, le=100)
    affected_accounts: list[str] = Field(default_factory=list)
    relevant_ips: list[str] = Field(default_factory=list)
    supporting_event_ids: list[str] = Field(default_factory=list)
    evidence_descriptions: list[str] = Field(default_factory=list)
    verification_status: Literal["verified", "partially_verified", "unverified"] = "verified"
    verification_notes: str = ""


class RecommendedAction(BaseModel):
    """Actionable response recommendation gated by mandatory human review."""

    action_id: str
    title: str
    priority: SeverityLevel
    description: str
    target_entities: list[str] = Field(default_factory=list)
    requires_human_review: bool = True


class HumanReviewState(BaseModel):
    """Human-in-the-loop review state for an investigation report."""

    status: ReviewDecision = "pending_review"
    reviewer: str | None = None
    notes: str = ""
    updated_at: datetime | None = None


class TimelineBucket(BaseModel):
    """Aggregated security event activity bucket for visualization."""

    bucket_label: str
    total_events: int
    failed_events: int
    success_events: int
    suspicious_events: int


class DatasetSummary(BaseModel):
    """Bounded, redacted overview of the uploaded log dataset."""

    total_events: int
    time_range_start: datetime | None = None
    time_range_end: datetime | None = None
    unique_source_ips: int
    unique_usernames: int
    event_type_counts: dict[str, int] = Field(default_factory=dict)
    status_counts: dict[str, int] = Field(default_factory=dict)
    top_source_ips: list[dict[str, Any]] = Field(default_factory=list)
    top_usernames: list[dict[str, Any]] = Field(default_factory=list)
    prompt_injection_alerts: int = 0
    redacted_field_count: int = 0


class InvestigationReport(BaseModel):
    """Complete structured incident investigation report."""

    investigation_id: str
    status: InvestigationStatus
    dataset_name: str
    executive_summary: str
    logs_analyzed: int
    incidents: list[DetectedIncident] = Field(default_factory=list)
    threat_categories: list[str] = Field(default_factory=list)
    risk_score: int = Field(ge=0, le=100, default=0)
    overall_severity: SeverityLevel = "Low"
    severity_distribution: dict[SeverityLevel, int] = Field(
        default_factory=lambda: {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    )
    affected_accounts: list[str] = Field(default_factory=list)
    relevant_ips: list[str] = Field(default_factory=list)
    supporting_event_ids: list[str] = Field(default_factory=list)
    evidence_descriptions: list[str] = Field(default_factory=list)
    investigation_limitations: list[str] = Field(default_factory=list)
    recommended_actions: list[RecommendedAction] = Field(default_factory=list)
    human_review: HumanReviewState = Field(default_factory=HumanReviewState)
    tool_executions: list[ToolExecutionRecord] = Field(default_factory=list)
    timeline_series: list[TimelineBucket] = Field(default_factory=list)
    dataset_summary: DatasetSummary | None = None
    model_used: str | None = None
    created_at: datetime
    completed_at: datetime | None = None
    error_message: str | None = None


class InvestigationStateResponse(BaseModel):
    """Live investigation status returned during polling and after completion."""

    investigation_id: str
    status: InvestigationStatus
    dataset_name: str
    progress_message: str
    logs_analyzed: int = 0
    tool_executions: list[ToolExecutionRecord] = Field(default_factory=list)
    report: InvestigationReport | None = None
    error_message: str | None = None


class SampleInvestigationRequest(BaseModel):
    """Request payload to investigate one of the built-in demonstration datasets."""

    dataset_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9_-]+$")


class HumanReviewRequest(BaseModel):
    """Request payload to record a human analyst review decision."""

    status: Literal["approved", "needs_followup", "rejected"]
    reviewer: str = Field(min_length=1, max_length=80)
    notes: str = Field(default="", max_length=1000)


class DatasetCatalogItem(BaseModel):
    """Metadata describing a synthetic demonstration dataset."""

    dataset_id: str
    name: str
    format: Literal["csv", "json", "text"]
    description: str
    event_count: int
    expected_severity: SeverityLevel
