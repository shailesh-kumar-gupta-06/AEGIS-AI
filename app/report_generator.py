"""Post-processing and evidence-enforced incident report builder."""

from __future__ import annotations

from datetime import datetime, timezone
import math
from typing import Any

from app.schemas import (
    DatasetSummary,
    DetectedIncident,
    HumanReviewState,
    InvestigationReport,
    RecommendedAction,
    SeverityLevel,
)
from app.security import sanitize_text
from app.tools import LogDatasetIndex, score_to_severity, verify_claim_semantics

VALID_SEVERITIES: set[str] = {"Low", "Medium", "High", "Critical"}


def _safe_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _normalize_severity(raw: Any, fallback_score: int = 0) -> SeverityLevel:
    if isinstance(raw, str):
        title = raw.strip().capitalize()
        if title in VALID_SEVERITIES:
            return title  # type: ignore[return-value]
    return score_to_severity(fallback_score)


def build_final_report(
    *,
    investigation_id: str,
    dataset_name: str,
    index: LogDatasetIndex,
    dataset_summary: DatasetSummary,
    agent_payload: dict[str, Any],
    tool_executions: list[Any],
    model_used: str,
    created_at: datetime,
    budget_exhausted: bool = False,
) -> InvestigationReport:
    """Construct a policy-compliant, evidence-verified InvestigationReport."""
    raw_incidents = _safe_list(agent_payload.get("incidents"))
    verified_incidents: list[DetectedIncident] = []
    limitations: list[str] = [
        sanitize_text(str(item), 300)
        for item in (_safe_list(agent_payload.get("investigation_limitations")))
        if str(item).strip()
    ]

    for idx, raw_inc in enumerate(raw_incidents, start=1):
        if not isinstance(raw_inc, dict):
            continue

        title = sanitize_text(str(raw_inc.get("title") or f"Security Finding {idx}"), 140)
        category = sanitize_text(str(raw_inc.get("category") or "Suspicious Activity"), 80)

        try:
            risk_score = max(0, min(100, int(raw_inc.get("risk_score", 40))))
        except (TypeError, ValueError, OverflowError):
            risk_score = 40

        severity = _normalize_severity(raw_inc.get("severity"), risk_score)
        try:
            confidence = float(raw_inc.get("confidence", 0.75))
            confidence = max(0.0, min(1.0, confidence)) if math.isfinite(confidence) else 0.0
        except (TypeError, ValueError, OverflowError):
            confidence = 0.75

        raw_obs_type = str(raw_inc.get("observation_type") or "suspected").strip().lower()
        raw_ids = [str(eid).strip() for eid in (_safe_list(raw_inc.get("supporting_event_ids"))) if str(eid).strip()]

        verification = verify_claim_semantics(
            title=title,
            category=category,
            observation_type=raw_obs_type,
            supporting_event_ids=raw_ids,
            events_by_id=index.events_by_id,
            severity=severity,
        )
        if not verification["verified"]:
            limitations.append(
                f"Rejected unverified claim '{sanitize_text(title, 80)}': {verification['reason']}"
            )
            continue

        matched_events = verification["matched_events"]
        observed_ips = verification["observed_ips"]
        observed_accounts = verification["observed_accounts"]
        obs_type = verification["observation_type"]
        verification_status = verification["verification_status"]
        evidence_cap = int(verification.get("evidence_score_cap", 100))

        verification_notes = verification["notes"]
        if risk_score > evidence_cap:
            risk_score = evidence_cap
            severity = score_to_severity(risk_score)
            verification_notes = (
                f"{verification_notes} Severity/risk capped to {severity} ({risk_score}) based on observed evidence."
            )
        else:
            severity = score_to_severity(risk_score)

        ev_descs = [
            sanitize_text(str(d), 300)
            for d in (_safe_list(raw_inc.get("evidence_descriptions")))
            if str(d).strip()
        ]
        if not ev_descs:
            ev_descs = [
                f"Backed by {len(matched_events)} log event(s) ({', '.join(e.event_id for e in matched_events[:5])})."
            ]

        verified_incidents.append(
            DetectedIncident(
                incident_id=f"INC-{len(verified_incidents) + 1:03d}",
                title=title,
                category=category,
                severity=severity,
                observation_type=obs_type,  # type: ignore[arg-type]
                confidence=round(confidence, 2),
                risk_score=risk_score,
                affected_accounts=observed_accounts,
                relevant_ips=observed_ips,
                supporting_event_ids=[e.event_id for e in matched_events],
                evidence_descriptions=ev_descs,
                verification_status=verification_status,  # type: ignore[arg-type]
                verification_notes=verification_notes,
            )
        )

    severity_dist: dict[SeverityLevel, int] = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for inc in verified_incidents:
        severity_dist[inc.severity] += 1

    try:
        overall_score = max(0, min(100, int(agent_payload.get("overall_risk_score", 0))))
    except (TypeError, ValueError, OverflowError):
        overall_score = max((inc.risk_score for inc in verified_incidents), default=0)

    if verified_incidents:
        overall_score = max(
            overall_score,
            max(inc.risk_score for inc in verified_incidents),
        )
    if not verified_incidents:
        overall_score = min(overall_score, 20)

    overall_severity = score_to_severity(overall_score)

    raw_actions = _safe_list(agent_payload.get("recommended_actions"))
    actions: list[RecommendedAction] = []
    verified_entities = {
        sanitize_text(entity, 80)
        for incident in verified_incidents
        for entity in (
            incident.affected_accounts
            + incident.relevant_ips
        )
    }
    for idx, act in enumerate(raw_actions, start=1):
        if not isinstance(act, dict):
            continue
        title = sanitize_text(str(act.get("title") or f"Review Finding {idx}"), 120)
        desc = sanitize_text(str(act.get("description") or "Conduct analyst verification before remediation."), 400)
        priority = _normalize_severity(act.get("priority"), overall_score)
        targets = [sanitize_text(str(t), 80) for t in (_safe_list(act.get("target_entities"))) if str(t).strip()]
        targets = list(dict.fromkeys(
            target for target in targets
            if target in verified_entities
        ))
        actions.append(
            RecommendedAction(
                action_id=f"ACT-{idx:03d}",
                title=title,
                priority=priority,
                description=desc,
                target_entities=targets,
                requires_human_review=True,
            )
        )

    if not actions:
        actions.append(
            RecommendedAction(
                action_id="ACT-001",
                title="Complete Analyst Review & Baseline Confirmation",
                priority=overall_severity,
                description=(
                    "Review investigation findings and supporting event IDs; confirm whether observed "
                    "activity aligns with authorized user or service behavior before taking action."
                ),
                target_entities=[],
                requires_human_review=True,
            )
        )

    all_accounts = sorted({acc for inc in verified_incidents for acc in inc.affected_accounts})
    all_ips = sorted({ip for inc in verified_incidents for ip in inc.relevant_ips})
    all_event_ids = list(
        dict.fromkeys(eid for inc in verified_incidents for eid in inc.supporting_event_ids)
    )
    all_evidence_descs = [desc for inc in verified_incidents for desc in inc.evidence_descriptions]
    threat_categories = sorted({inc.category for inc in verified_incidents})

    standard_limitations = [
        "Analysis is scoped strictly to the uploaded log dataset; external threat intelligence, geo-IP, and endpoint telemetry are not queried.",
        "AEGIS AI operates in read-only mode. It recommends but does not execute automated blocking, firewall changes, or account lockouts.",
    ]
    if budget_exhausted:
        standard_limitations.append("Investigation reached the configured tool-call budget limit before finishing additional queries.")
    if dataset_summary.prompt_injection_alerts > 0:
        standard_limitations.append(
            f"{dataset_summary.prompt_injection_alerts} log message(s) contained prompt-injection-like patterns and were neutralized as untrusted data."
        )

    merged_limitations = list(dict.fromkeys([*limitations, *standard_limitations]))

    confirmed_count = sum(
        inc.observation_type == "confirmed"
        for inc in verified_incidents
    )
    suspected_count = len(verified_incidents) - confirmed_count

    exec_summary = (
        f"Analyzed {len(index.events)} log events. "
        f"Identified {len(verified_incidents)} evidence-supported findings: "
        f"{confirmed_count} confirmed observations and "
        f"{suspected_count} suspected threats. "
        f"Overall assessed risk: {overall_score}/100 "
        f"({overall_severity}). "
    )

    if not verified_incidents:
        exec_summary += "No incidents were verified from the available evidence. "
    else:
        exec_summary += (
            f"Supporting evidence includes {len(all_event_ids)} events, "
            f"{len(all_accounts)} accounts and {len(all_ips)} IP addresses. "
        )

    if budget_exhausted:
        exec_summary += "Investigation incomplete: execution budget reached. "

    exec_summary += "Human review is required before response actions."

    return InvestigationReport(
        investigation_id=investigation_id,
        status="incomplete" if budget_exhausted else "completed",
        dataset_name=dataset_name,
        executive_summary=exec_summary,
        logs_analyzed=len(index.events),
        incidents=verified_incidents,
        threat_categories=threat_categories,
        risk_score=overall_score,
        overall_severity=overall_severity,
        severity_distribution=severity_dist,
        affected_accounts=all_accounts,
        relevant_ips=all_ips,
        supporting_event_ids=all_event_ids,
        evidence_descriptions=all_evidence_descs,
        investigation_limitations=merged_limitations,
        recommended_actions=actions,
        human_review=HumanReviewState(status="pending_review"),
        tool_executions=tool_executions,
        timeline_series=index.build_timeline_series(),
        dataset_summary=dataset_summary,
        model_used=model_used,
        created_at=created_at,
        completed_at=datetime.now(timezone.utc),
    )
