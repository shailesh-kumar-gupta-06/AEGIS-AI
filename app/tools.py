"""Read-only, evidence-backed security investigation tools for Gemini function calling."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from datetime import timedelta
import re
from typing import Any, Callable
from google.genai import types
from pydantic import BaseModel, Field, ValidationError

from app.schemas import DatasetSummary, NormalizedLogEvent, SeverityLevel, TimelineBucket
from app.security import neutralize_for_model

FAILED_STATUSES = {"failed", "denied", "blocked"}
SUCCESS_STATUSES = {"success"}
PRIVILEGE_KEYWORDS = ("sudo", "privilege", "admin", "root", "unauthorized", "escalation", "role_change")


class ToolArgumentError(ValueError):
    """Raised when Gemini or a caller supplies invalid tool arguments."""


class ThreatDetectionArgs(BaseModel):
    min_failed_attempts: int = Field(default=3, ge=2, le=50)
    window_minutes: int = Field(default=15, ge=1, le=1440)
    event_type_filter: str | None = Field(default=None, max_length=64)


class LogCorrelationArgs(BaseModel):
    source_ip: str | None = Field(default=None, max_length=64)
    username: str | None = Field(default=None, max_length=80)
    window_minutes: int = Field(default=30, ge=1, le=1440)


class IpAnalysisArgs(BaseModel):
    ip_address: str | None = Field(default=None, max_length=64)
    top_n: int = Field(default=10, ge=1, le=50)


class RiskAssessmentArgs(BaseModel):
    focus_ips: list[str] | None = Field(default=None, max_length=25)
    focus_usernames: list[str] | None = Field(default=None, max_length=25)


class ClaimToVerify(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    category: str = Field(default="", max_length=80)
    observation_type: str = Field(default="suspected", max_length=32)
    claimed_ips: list[str] = Field(default_factory=list, max_length=25)
    claimed_accounts: list[str] = Field(default_factory=list, max_length=25)
    claimed_window_minutes: int | None = Field(default=None, ge=1, le=10080)
    supporting_event_ids: list[str] = Field(default_factory=list, max_length=100)


class EvidenceVerificationArgs(BaseModel):
    claims: list[ClaimToVerify] = Field(min_length=1, max_length=20)


class LogDatasetIndex:
    """Pre-indexed, read-only view of normalized logs for fast investigation queries."""

    def __init__(self, index_events: list[NormalizedLogEvent]) -> None:
        self.events = sorted(index_events, key=lambda e: e.timestamp)
        self.events_by_id: dict[str, NormalizedLogEvent] = {}
        self.events_by_ip: dict[str, list[NormalizedLogEvent]] = defaultdict(list)
        self.events_by_user: dict[str, list[NormalizedLogEvent]] = defaultdict(list)
        self.failed_by_ip: dict[str, list[NormalizedLogEvent]] = defaultdict(list)
        self.failed_by_user: dict[str, list[NormalizedLogEvent]] = defaultdict(list)
        self.unauthorized_events: list[NormalizedLogEvent] = []
        self.injection_events: list[NormalizedLogEvent] = []

        for ev in self.events:
            self.events_by_id[ev.event_id] = ev
            if ev.original_event_id and ev.original_event_id not in self.events_by_id:
                self.events_by_id[ev.original_event_id] = ev
            self.events_by_ip[ev.source_ip].append(ev)
            if ev.username:
                self.events_by_user[ev.username].append(ev)
            is_failed = ev.status in FAILED_STATUSES
            if is_failed:
                self.failed_by_ip[ev.source_ip].append(ev)
                if ev.username:
                    self.failed_by_user[ev.username].append(ev)
            if ev.status in {"denied", "blocked"} or any(
                kw in ev.event_type or kw in ev.action or kw in ev.message.lower()
                for kw in PRIVILEGE_KEYWORDS
            ):
                self.unauthorized_events.append(ev)
            if ev.prompt_injection_flagged:
                self.injection_events.append(ev)

    def build_dataset_summary(self, max_sample_events: int = 25) -> tuple[DatasetSummary, list[dict[str, Any]]]:
        """Return a bounded, redacted summary and small sample of events for Gemini context."""
        event_type_counts = Counter(ev.event_type for ev in self.events)
        status_counts = Counter(ev.status for ev in self.events)
        ip_counts = Counter(ev.source_ip for ev in self.events)
        user_counts = Counter(ev.username for ev in self.events if ev.username)

        redacted_count = 0
        injection_alerts = sum(1 for ev in self.events if ev.prompt_injection_flagged)

        top_ips = [
            {
                "source_ip": ip,
                "count": count,
                "failed_count": len(self.failed_by_ip.get(ip, ())),
            }
            for ip, count in ip_counts.most_common(10)
        ]
        top_users = [
            {
                "username": user,
                "count": count,
                "failed_count": len(self.failed_by_user.get(user, ())),
            }
            for user, count in user_counts.most_common(10)
        ]

        # Prioritize failed/denied events plus a few normal events while staying strictly bounded.
        suspicious = [ev for ev in self.events if ev.status in FAILED_STATUSES or ev.prompt_injection_flagged]
        normal = [ev for ev in self.events if ev.status not in FAILED_STATUSES and not ev.prompt_injection_flagged]
        selected = (suspicious[: max_sample_events - min(5, len(normal))] + normal[:5])[:max_sample_events]

        sample_records: list[dict[str, Any]] = []
        for ev in selected:
            safe_msg, _, hits = neutralize_for_model(ev.message, max_length=220)
            redacted_count += hits
            sample_records.append(
                {
                    "event_id": ev.event_id,
                    "timestamp": ev.timestamp.isoformat(),
                    "source_ip": ev.source_ip,
                    "username": ev.username,
                    "event_type": ev.event_type,
                    "action": ev.action,
                    "status": ev.status,
                    "message": safe_msg,
                    "prompt_injection_flagged": ev.prompt_injection_flagged,
                }
            )

        summary = DatasetSummary(
            total_events=len(self.events),
            time_range_start=self.events[0].timestamp if self.events else None,
            time_range_end=self.events[-1].timestamp if self.events else None,
            unique_source_ips=len(self.events_by_ip),
            unique_usernames=len(self.events_by_user),
            event_type_counts=dict(event_type_counts),
            status_counts=dict(status_counts),
            top_source_ips=top_ips,
            top_usernames=top_users,
            prompt_injection_alerts=injection_alerts,
            redacted_field_count=redacted_count,
        )
        return summary, sample_records

    def build_timeline_series(self, max_buckets: int = 16) -> list[TimelineBucket]:
        """Bucket events chronologically for the frontend activity chart."""
        if not self.events:
            return []

        start = self.events[0].timestamp
        end = self.events[-1].timestamp
        span_seconds = max((end - start).total_seconds(), 1.0)
        bucket_count = min(max_buckets, max(1, len(self.events)))
        if span_seconds < 60:
            bucket_count = min(8, len(self.events))

        bucket_width = span_seconds / bucket_count
        buckets: list[dict[str, int]] = [
            {"total": 0, "failed": 0, "success": 0, "suspicious": 0}
            for _ in range(bucket_count)
        ]

        for ev in self.events:
            offset = (ev.timestamp - start).total_seconds()
            idx = min(bucket_count - 1, max(0, int(offset / bucket_width)))
            buckets[idx]["total"] += 1
            if ev.status in FAILED_STATUSES:
                buckets[idx]["failed"] += 1
                buckets[idx]["suspicious"] += 1
            elif ev.status in SUCCESS_STATUSES:
                buckets[idx]["success"] += 1
            if ev.prompt_injection_flagged:
                buckets[idx]["suspicious"] += 1

        result: list[TimelineBucket] = []
        for i, counts in enumerate(buckets):
            bucket_ts = start + timedelta(seconds=i * bucket_width)
            label = bucket_ts.strftime("%H:%M:%S") if span_seconds < 86400 else bucket_ts.strftime("%m-%d %H:%M")
            result.append(
                TimelineBucket(
                    bucket_label=label,
                    total_events=counts["total"],
                    failed_events=counts["failed"],
                    success_events=counts["success"],
                    suspicious_events=counts["suspicious"],
                )
            )
        return result


class SecurityToolSuite:
    """Stateful-per-investigation read-only tool suite with intra-investigation caching."""

    def __init__(self, index: LogDatasetIndex) -> None:
        self.index = index
        self._cache: dict[str, dict[str, Any]] = {}

    def threat_detection_tool(self, **raw_args: Any) -> dict[str, Any]:
        """Detect repeated failed auth attempts, unauthorized access, and suspicious patterns."""
        args = self._validate_args(ThreatDetectionArgs, raw_args)
        cache_key = f"threat:{args.min_failed_attempts}:{args.window_minutes}:{args.event_type_filter}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        window = timedelta(minutes=args.window_minutes)
        findings: list[dict[str, Any]] = []

        if args.event_type_filter:
            filt = args.event_type_filter.strip().lower()
            events = [e for e in self.index.events if e.event_type == filt]
            events_count = len(events)
            by_ip: dict[str, list[NormalizedLogEvent]] = defaultdict(list)
            by_user: dict[str, list[NormalizedLogEvent]] = defaultdict(list)
            unauthorized_events: list[NormalizedLogEvent] = []
            injection_events: list[NormalizedLogEvent] = []
            for ev in events:
                if ev.status in FAILED_STATUSES:
                    by_ip[ev.source_ip].append(ev)
                    if ev.username:
                        by_user[ev.username].append(ev)
                if ev.status in {"denied", "blocked"} or any(
                    kw in ev.event_type or kw in ev.action or kw in ev.message.lower()
                    for kw in PRIVILEGE_KEYWORDS
                ):
                    unauthorized_events.append(ev)
                if ev.prompt_injection_flagged:
                    injection_events.append(ev)
        else:
            events_count = len(self.index.events)
            by_ip = self.index.failed_by_ip
            by_user = self.index.failed_by_user
            unauthorized_events = self.index.unauthorized_events
            injection_events = self.index.injection_events

        # 1. Repeated failed attempts per source IP in sliding time window.
        for ip, ip_fails in by_ip.items():
            if len(ip_fails) < args.min_failed_attempts:
                continue
            best_window = self._max_sliding_window(ip_fails, window)
            if len(best_window) >= args.min_failed_attempts:
                accounts = sorted({e.username for e in best_window if e.username})
                findings.append(
                    {
                        "pattern": "repeated_failed_auth_by_ip",
                        "observation_type": "confirmed",
                        "source_ip": ip,
                        "affected_accounts": accounts[:25],
                        "failure_count": len(best_window),
                        "window_start": best_window[0].timestamp.isoformat(),
                        "window_end": best_window[-1].timestamp.isoformat(),
                        "supporting_event_ids": [e.event_id for e in best_window[:30]],
                        "summary": (
                            f"Source IP {ip} generated {len(best_window)} failed/denied events "
                            f"within {args.window_minutes} minutes"
                            + (f" targeting {len(accounts)} account(s)." if accounts else ".")
                        ),
                    }
                )

        # 2. Repeated failed attempts per username.
        for user, user_fails in by_user.items():
            if len(user_fails) < args.min_failed_attempts:
                continue
            best_window = self._max_sliding_window(user_fails, window)
            if len(best_window) >= args.min_failed_attempts:
                ips = sorted({e.source_ip for e in best_window})
                findings.append(
                    {
                        "pattern": "repeated_failed_auth_by_account",
                        "observation_type": "confirmed",
                        "source_ips": ips[:25],
                        "affected_accounts": [user],
                        "failure_count": len(best_window),
                        "window_start": best_window[0].timestamp.isoformat(),
                        "window_end": best_window[-1].timestamp.isoformat(),
                        "supporting_event_ids": [e.event_id for e in best_window[:30]],
                        "summary": (
                            f"Account '{user}' experienced {len(best_window)} failed attempts "
                            f"from {len(ips)} source IP(s) within {args.window_minutes} minutes."
                        ),
                    }
                )

        # 3. Unauthorized access / privilege-related events.
        if unauthorized_events:
            findings.append(
                {
                    "pattern": "unauthorized_or_privileged_activity",
                    "observation_type": "confirmed",
                    "source_ips": sorted({e.source_ip for e in unauthorized_events})[:25],
                    "affected_accounts": sorted({e.username for e in unauthorized_events if e.username})[:25],
                    "event_count": len(unauthorized_events),
                    "supporting_event_ids": [e.event_id for e in unauthorized_events[:30]],
                    "summary": (
                        f"Observed {len(unauthorized_events)} denied, blocked, or privilege-sensitive event(s)."
                    ),
                }
            )

        if injection_events:
            findings.append(
                {
                    "pattern": "suspicious_log_payload_injection_pattern",
                    "observation_type": "confirmed",
                    "source_ips": sorted({e.source_ip for e in injection_events})[:25],
                    "affected_accounts": sorted({e.username for e in injection_events if e.username})[:25],
                    "event_count": len(injection_events),
                    "supporting_event_ids": [e.event_id for e in injection_events[:25]],
                    "summary": (
                        f"Detected {len(injection_events)} log message(s) containing prompt-injection-like text; "
                        "treated strictly as untrusted log payloads."
                    ),
                }
            )

        result = {
            "tool": "threat_detection_tool",
            "events_inspected": events_count,
            "findings_count": len(findings),
            "findings": findings,
        }
        self._cache[cache_key] = result
        return result

    def log_correlation_tool(self, **raw_args: Any) -> dict[str, Any]:
        """Correlate related events by timestamps, source IPs, usernames, and event types in O(N) time."""
        args = self._validate_args(LogCorrelationArgs, raw_args)
        cache_key = f"corr:{args.source_ip}:{args.username}:{args.window_minutes}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        if args.source_ip and args.username:
            events = [
                e for e in self.index.events_by_ip.get(args.source_ip, ())
                if e.username == args.username
            ]
        elif args.source_ip:
            events = self.index.events_by_ip.get(args.source_ip, [])
        elif args.username:
            events = self.index.events_by_user.get(args.username, [])
        else:
            events = self.index.events

        window = timedelta(minutes=args.window_minutes)
        correlations: list[dict[str, Any]] = []

        # Pattern 1: Repeated failures followed by a successful login using O(K) deque window.
        if not args.source_ip and not args.username:
            by_user = self.index.events_by_user
            by_ip = self.index.events_by_ip
        else:
            by_user = defaultdict(list)
            by_ip = defaultdict(list)
            for ev in events:
                by_ip[ev.source_ip].append(ev)
                if ev.username:
                    by_user[ev.username].append(ev)

        for user, user_events in by_user.items():
            recent_fails: deque[NormalizedLogEvent] = deque()
            for ev in user_events:
                if ev.status in FAILED_STATUSES:
                    recent_fails.append(ev)
                    continue
                if ev.status not in SUCCESS_STATUSES:
                    continue
                while recent_fails and (ev.timestamp - recent_fails[0].timestamp) > window:
                    recent_fails.popleft()
                if len(recent_fails) >= 2:
                    same_ip_count = sum(1 for p in recent_fails if p.source_ip == ev.source_ip)
                    fail_ips = sorted({p.source_ip for p in recent_fails})
                    tail_fails = list(recent_fails)[-29:]
                    correlations.append(
                        {
                            "correlation_type": "failed_logins_followed_by_success",
                            "observation_type": "suspected",
                            "compromise_confirmed": False,
                            "requires_human_verification": True,
                            "username": user,
                            "success_source_ip": ev.source_ip,
                            "failure_source_ips": fail_ips[:25],
                            "prior_failure_count": len(recent_fails),
                            "same_ip_failure_count": same_ip_count,
                            "supporting_event_ids": [p.event_id for p in tail_fails] + [ev.event_id],
                            "summary": (
                                f"Account '{user}' had {len(recent_fails)} failed attempt(s) within "
                                f"{args.window_minutes} minutes before a successful event ({ev.event_id}) "
                                f"from {ev.source_ip}. Compromise is NOT confirmed by this pattern alone."
                            ),
                        }
                    )

        # Pattern 2: Multi-account targeting from a single source IP.
        for ip, ip_events in by_ip.items():
            targeted_users = sorted({e.username for e in ip_events if e.username})
            failed_users = sorted({e.username for e in ip_events if e.username and e.status in FAILED_STATUSES})
            if len(targeted_users) >= 3 and len(failed_users) >= 2:
                correlations.append(
                    {
                        "correlation_type": "multi_account_targeting_from_single_ip",
                        "observation_type": "suspected",
                        "source_ip": ip,
                        "targeted_accounts": targeted_users[:25],
                        "accounts_with_failures": failed_users[:25],
                        "total_events": len(ip_events),
                        "supporting_event_ids": [e.event_id for e in ip_events[:30]],
                        "summary": (
                            f"Source IP {ip} interacted with {len(targeted_users)} distinct accounts "
                            f"({len(failed_users)} with failed events), consistent with password spraying "
                            "or multi-account probing."
                        ),
                    }
                )

        # Pattern 3: Distributed failures on a single account across multiple IPs.
        for user, user_events in by_user.items():
            fail_events = [e for e in user_events if e.status in FAILED_STATUSES]
            fail_ips = sorted({e.source_ip for e in fail_events})
            if len(fail_ips) >= 2:
                correlations.append(
                    {
                        "correlation_type": "multi_ip_failures_on_single_account",
                        "observation_type": "suspected",
                        "username": user,
                        "source_ips": fail_ips[:25],
                        "failure_count": len(fail_events),
                        "supporting_event_ids": [e.event_id for e in fail_events[:30]],
                        "summary": (
                            f"Account '{user}' recorded {len(fail_events)} failed attempts across "
                            f"{len(fail_ips)} distinct IP addresses."
                        ),
                    }
                )

        result = {
            "tool": "log_correlation_tool",
            "events_inspected": len(events),
            "correlations_count": len(correlations),
            "correlations": correlations[:30],
        }
        self._cache[cache_key] = result
        return result

    def ip_analysis_tool(self, **raw_args: Any) -> dict[str, Any]:
        """Analyze IP activity, frequency, unique accounts, and behavior within the dataset."""
        args = self._validate_args(IpAnalysisArgs, raw_args)
        cache_key = f"ip:{args.ip_address}:{args.top_n}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        if args.ip_address:
            ips_to_inspect = [args.ip_address] if args.ip_address in self.index.events_by_ip else []
        else:
            sorted_ips = sorted(
                self.index.events_by_ip.items(),
                key=lambda item: (
                    sum(1 for e in item[1] if e.status in FAILED_STATUSES),
                    len(item[1]),
                ),
                reverse=True,
            )
            ips_to_inspect = [ip for ip, _ in sorted_ips[: args.top_n]]

        profiles: list[dict[str, Any]] = []
        for ip in ips_to_inspect:
            ev_list = self.index.events_by_ip[ip]
            failed = [e for e in ev_list if e.status in FAILED_STATUSES]
            succeeded = [e for e in ev_list if e.status in SUCCESS_STATUSES]
            accounts = sorted({e.username for e in ev_list if e.username})
            event_types = dict(Counter(e.event_type for e in ev_list))
            fail_ratio = round(len(failed) / len(ev_list), 3) if ev_list else 0.0

            flags: list[str] = []
            if len(failed) >= 5:
                flags.append("high_failure_volume")
            if len(accounts) >= 3:
                flags.append("multi_account_activity")
            if fail_ratio >= 0.7 and len(ev_list) >= 3:
                flags.append("high_failure_ratio")
            if failed and succeeded:
                flags.append("mixed_failure_and_success")

            profiles.append(
                {
                    "ip_address": ip,
                    "total_events": len(ev_list),
                    "failed_or_denied_events": len(failed),
                    "successful_events": len(succeeded),
                    "failure_ratio": fail_ratio,
                    "unique_accounts_affected": accounts,
                    "event_types": event_types,
                    "first_seen": ev_list[0].timestamp.isoformat(),
                    "last_seen": ev_list[-1].timestamp.isoformat(),
                    "behavioral_flags": flags,
                    "supporting_event_ids": [e.event_id for e in ev_list[:30]],
                }
            )

        result = {
            "tool": "ip_analysis_tool",
            "analyzed_ip_count": len(profiles),
            "ip_profiles": profiles,
            "external_reputation": (
                "Not queried. Analysis reflects strictly observed activity inside the uploaded dataset; "
                "external threat intelligence or geolocation is not fabricated."
            ),
        }
        self._cache[cache_key] = result
        return result

    def risk_assessment_tool(self, **raw_args: Any) -> dict[str, Any]:
        """Calculate transparent, evidence-based risk scores and Low/Medium/High/Critical severity."""
        args = self._validate_args(RiskAssessmentArgs, raw_args)
        cache_key = f"risk:{tuple(args.focus_ips or [])}:{tuple(args.focus_usernames or [])}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        threats = self.threat_detection_tool()
        correlations = self.log_correlation_tool()
        ip_report = self.ip_analysis_tool(top_n=20)

        focus_ips = set(args.focus_ips or [])
        focus_users = set(args.focus_usernames or [])

        score_factors: list[dict[str, Any]] = []
        total_score = 0

        # Factor 1: Repeated failed auth bursts
        ip_fail_findings = [
            f for f in threats["findings"] if f["pattern"] == "repeated_failed_auth_by_ip"
            and (not focus_ips or f["source_ip"] in focus_ips)
        ]
        if ip_fail_findings:
            max_fails = max(f["failure_count"] for f in ip_fail_findings)
            pts = 30 if max_fails >= 8 else (25 if max_fails >= 5 else 15)
            total_score += pts
            score_factors.append(
                {
                    "factor": "repeated_failed_authentication",
                    "points": pts,
                    "rationale": f"Peak of {max_fails} failed attempts from a single IP in 15m window.",
                    "supporting_event_ids": ip_fail_findings[0]["supporting_event_ids"][:20],
                }
            )

        # Factor 2: Failed logins followed by success
        post_fail_success = [
            c for c in correlations["correlations"]
            if c["correlation_type"] == "failed_logins_followed_by_success"
            and (not focus_users or c["username"] in focus_users)
        ]
        if post_fail_success:
            pts = 25
            total_score += pts
            score_factors.append(
                {
                    "factor": "failed_logins_followed_by_success",
                    "points": pts,
                    "rationale": (
                        f"{len(post_fail_success)} account(s) had repeated failures followed by a success event "
                        "(suspected credential compromise risk; requires verification)."
                    ),
                    "supporting_event_ids": post_fail_success[0]["supporting_event_ids"][:20],
                }
            )

        # Factor 3: Multi-account targeting
        multi_acct = [
            c for c in correlations["correlations"]
            if c["correlation_type"] == "multi_account_targeting_from_single_ip"
        ]
        if multi_acct:
            pts = 20
            total_score += pts
            score_factors.append(
                {
                    "factor": "multi_account_targeting",
                    "points": pts,
                    "rationale": (
                        f"Single source IP targeted {len(multi_acct[0]['targeted_accounts'])} accounts."
                    ),
                    "supporting_event_ids": multi_acct[0]["supporting_event_ids"][:20],
                }
            )

        # Factor 4: Unauthorized/denied/privileged events
        unauth = [
            f for f in threats["findings"]
            if f["pattern"] == "unauthorized_or_privileged_activity"
        ]
        if unauth:
            pts = 20 if unauth[0]["event_count"] >= 3 else 12
            total_score += pts
            score_factors.append(
                {
                    "factor": "unauthorized_or_privileged_activity",
                    "points": pts,
                    "rationale": f"{unauth[0]['event_count']} denied, blocked, or privilege-related event(s).",
                    "supporting_event_ids": unauth[0]["supporting_event_ids"][:20],
                }
            )

        # Factor 5: Elevated failure ratio across active IPs
        high_ratio_ips = [
            p for p in ip_report["ip_profiles"]
            if p["failure_ratio"] >= 0.7 and p["total_events"] >= 4
        ]
        if high_ratio_ips:
            pts = 10
            total_score += pts
            score_factors.append(
                {
                    "factor": "high_ip_failure_ratio",
                    "points": pts,
                    "rationale": f"{len(high_ratio_ips)} IP(s) exhibited >=70% failure rate across >=4 events.",
                    "supporting_event_ids": high_ratio_ips[0]["supporting_event_ids"][:15],
                }
            )

        bounded_score = min(100, total_score)
        severity = score_to_severity(bounded_score)

        result = {
            "tool": "risk_assessment_tool",
            "overall_risk_score": bounded_score,
            "severity": severity,
            "scoring_thresholds": {
                "Low": "0-24",
                "Medium": "25-59",
                "High": "60-84",
                "Critical": "85-100",
            },
            "score_factors": score_factors,
            "methodology": "Additive, deterministic scoring strictly from observed log evidence.",
        }
        self._cache[cache_key] = result
        return result

    def evidence_verification_tool(self, **raw_args: Any) -> dict[str, Any]:
        """Verify that candidate findings are backed by real, semantically matching log records."""
        args = self._validate_args(EvidenceVerificationArgs, raw_args)
        verified_claims: list[dict[str, Any]] = []
        rejected_claims: list[dict[str, Any]] = []

        for claim in args.claims:
            outcome = verify_claim_semantics(
                title=claim.title,
                category=claim.category,
                observation_type=claim.observation_type,
                claimed_ips=claim.claimed_ips,
                claimed_accounts=claim.claimed_accounts,
                claimed_window_minutes=claim.claimed_window_minutes,
                supporting_event_ids=claim.supporting_event_ids,
                events_by_id=self.index.events_by_id,
            )
            if not outcome["verified"]:
                rejected_claims.append(
                    {
                        "title": claim.title,
                        "verified": False,
                        "verification_status": "unverified",
                        "reason": outcome["reason"],
                        "missing_event_ids": outcome["missing_event_ids"],
                    }
                )
                continue

            verified_claims.append(
                {
                    "title": claim.title,
                    "verified": True,
                    "verification_status": outcome["verification_status"],
                    "observation_type": outcome["observation_type"],
                    "verified_event_ids": [e.event_id for e in outcome["matched_events"]],
                    "verified_ips": outcome["observed_ips"],
                    "verified_accounts": outcome["observed_accounts"],
                    "removed_invalid_event_ids": outcome["missing_event_ids"],
                    "notes": outcome["notes"],
                }
            )

        return {
            "tool": "evidence_verification_tool",
            "verified_count": len(verified_claims),
            "rejected_count": len(rejected_claims),
            "verified_claims": verified_claims,
            "rejected_claims": rejected_claims,
        }

    def execute(self, tool_name: str, raw_args: dict[str, Any]) -> dict[str, Any]:
        """Dispatch a tool call by name with strict argument validation."""
        dispatch: dict[str, Callable[..., dict[str, Any]]] = {
            "threat_detection_tool": self.threat_detection_tool,
            "log_correlation_tool": self.log_correlation_tool,
            "ip_analysis_tool": self.ip_analysis_tool,
            "risk_assessment_tool": self.risk_assessment_tool,
            "evidence_verification_tool": self.evidence_verification_tool,
        }
        if tool_name not in dispatch:
            raise ToolArgumentError(
                f"Unknown or unauthorized tool '{tool_name}'. Allowed tools: {', '.join(sorted(dispatch))}."
            )
        if not isinstance(raw_args, dict):
            raise ToolArgumentError(f"Tool '{tool_name}' arguments must be a JSON object.")
        return dispatch[tool_name](**raw_args)

    @staticmethod
    def _validate_args(model_cls: type[BaseModel], raw_args: dict[str, Any]) -> Any:
        try:
            return model_cls(**raw_args)
        except ValidationError as exc:
            raise ToolArgumentError(f"Invalid tool arguments: {exc.errors()[0]['msg']}") from exc

    @staticmethod
    def _max_sliding_window(
        events: list[NormalizedLogEvent],
        window: timedelta,
    ) -> list[NormalizedLogEvent]:
        if not events:
            return []
        best_start = 0
        best_end = 0
        left = 0
        for right in range(len(events)):
            while events[right].timestamp - events[left].timestamp > window:
                left += 1
            if (right - left) > (best_end - best_start):
                best_start, best_end = left, right
        return events[best_start : best_end + 1]


_INFERENTIAL_CATEGORIES = (
    "compromis",
    "account takeover",
    "breach",
    "insider",
    "exfiltration",
    "lateral",
)
_WINDOW_PHRASE_RE = re.compile(r"\bwithin\s+(\d+)\s*(minute|minutes|min|second|seconds|sec)\b", re.IGNORECASE)


def _max_cluster_in_window(events: list[NormalizedLogEvent], window: timedelta) -> int:
    if not events:
        return 0
    best = 1
    left = 0
    for right in range(len(events)):
        while events[right].timestamp - events[left].timestamp > window:
            left += 1
        best = max(best, right - left + 1)
    return best


def verify_claim_semantics(
    *,
    title: str,
    category: str = "",
    observation_type: str = "suspected",
    claimed_ips: list[str] | None = None,
    claimed_accounts: list[str] | None = None,
    claimed_window_minutes: int | None = None,
    supporting_event_ids: list[str],
    events_by_id: dict[str, NormalizedLogEvent],
    severity: str | None = None,
) -> dict[str, Any]:
    """Verify event existence, entity consistency, sequence, time window, and semantic alignment."""
    matched_events: list[NormalizedLogEvent] = []
    missing_ids: list[str] = []
    seen_canonical_ids: set[str] = set()

    for eid in supporting_event_ids:
        ev = events_by_id.get(eid)
        if ev is None:
            missing_ids.append(eid)
        elif ev.event_id not in seen_canonical_ids:
            matched_events.append(ev)
            seen_canonical_ids.add(ev.event_id)

    if not matched_events:
        return {
            "verified": False,
            "verification_status": "unverified",
            "reason": "Insufficient evidence: none of the cited supporting_event_ids exist in the dataset.",
            "missing_event_ids": missing_ids,
        }

    matched_events.sort(key=lambda e: e.timestamp)

    observed_ips = {e.source_ip for e in matched_events}
    observed_accounts = {e.username for e in matched_events if e.username}
    req_ips = [ip for ip in (claimed_ips or []) if ip]
    req_accounts = [u for u in (claimed_accounts or []) if u]

    if req_ips and not any(ip in observed_ips for ip in req_ips):
        return {
            "verified": False,
            "verification_status": "unverified",
            "reason": "Semantic mismatch: none of the claimed IP addresses appear in the cited log events.",
            "missing_event_ids": missing_ids,
        }
    if req_accounts and not any(u in observed_accounts for u in req_accounts):
        return {
            "verified": False,
            "verification_status": "unverified",
            "reason": "Semantic mismatch: none of the claimed accounts appear in the cited log events.",
            "missing_event_ids": missing_ids,
        }

    unmatched_ips = [ip for ip in req_ips if ip not in observed_ips]
    unmatched_accounts = [u for u in req_accounts if u not in observed_accounts]

    failed_events = [e for e in matched_events if e.status in FAILED_STATUSES]
    success_events = [e for e in matched_events if e.status in SUCCESS_STATUSES]
    priv_events = [
        e
        for e in matched_events
        if e.status in {"denied", "blocked"}
        or any(kw in e.event_type or kw in e.action or kw in e.message.lower() for kw in PRIVILEGE_KEYWORDS)
    ]
    injection_events = [e for e in matched_events if e.prompt_injection_flagged]

    claim_text = f"{title} {category}".lower()
    span = matched_events[-1].timestamp - matched_events[0].timestamp

    # Time window verification (explicit arg or phrase in claim text).
    effective_window: timedelta | None = None
    if claimed_window_minutes is not None:
        effective_window = timedelta(minutes=claimed_window_minutes)
    else:
        win_match = _WINDOW_PHRASE_RE.search(claim_text)
        if win_match:
            val = int(win_match.group(1))
            unit = win_match.group(2).lower()
            effective_window = timedelta(seconds=val) if unit.startswith("sec") else timedelta(minutes=val)

    if effective_window is not None and span > effective_window:
        return {
            "verified": False,
            "verification_status": "unverified",
            "reason": (
                f"Time window mismatch: cited events span {int(span.total_seconds())}s, "
                f"exceeding claimed window of {int(effective_window.total_seconds())}s."
            ),
            "missing_event_ids": missing_ids,
        }

    # Semantic check 1: Threat claims alleging failure/brute-force/spray require failed/denied events.
    if any(
        kw in claim_text
        for kw in (
            "brute",
            "repeated fail",
            "failed login",
            "failed auth",
            "password spray",
            "credential",
            "stuffing",
            "lockout",
            "rate-limit",
        )
    ):
        if not failed_events:
            return {
                "verified": False,
                "verification_status": "unverified",
                "reason": "Semantic mismatch: claim alleges failed/brute-force authentication, but cited events contain no failed, denied, or blocked entries.",
                "missing_event_ids": missing_ids,
            }
        if ("brute" in claim_text or "repeated" in claim_text) and not priv_events:
            if len(failed_events) < 3:
                return {
                    "verified": False,
                    "verification_status": "unverified",
                    "reason": "Insufficient evidence: brute-force or repeated-failure claim requires at least 3 failed/denied events.",
                    "missing_event_ids": missing_ids,
                }
            if _max_cluster_in_window(failed_events, timedelta(minutes=60)) < 3:
                return {
                    "verified": False,
                    "verification_status": "unverified",
                    "reason": "Time window mismatch: brute-force/repeated failure events are too dispersed (>60m apart) to represent a burst.",
                    "missing_event_ids": missing_ids,
                }
        if ("spray" in claim_text or "multi-account" in claim_text or "multi_account" in claim_text) and len(
            {e.username for e in failed_events if e.username}
        ) < 2:
            return {
                "verified": False,
                "verification_status": "unverified",
                "reason": "Semantic mismatch: multi-account spray claim requires failed events across at least 2 distinct accounts.",
                "missing_event_ids": missing_ids,
            }

    # Semantic check 2: Failed-then-success claims require chronological sequence (failure BEFORE success).
    if "followed by success" in claim_text or "after fail" in claim_text or "post-failure" in claim_text:
        if not failed_events or not success_events:
            return {
                "verified": False,
                "verification_status": "unverified",
                "reason": "Semantic mismatch: failed-then-success claim requires both failed and successful events in supporting evidence.",
                "missing_event_ids": missing_ids,
            }
        if failed_events[0].timestamp > success_events[-1].timestamp:
            return {
                "verified": False,
                "verification_status": "unverified",
                "reason": "Sequence mismatch: cited failed events all occurred after the successful login event.",
                "missing_event_ids": missing_ids,
            }

    # Semantic check 3: Unauthorized/denied/privilege claims require matching evidence.
    if any(
        kw in claim_text
        for kw in ("unauthorized", "privilege", "escalation", "sudo", "admin portal", "forbidden")
    ) and not priv_events:
        return {
            "verified": False,
            "verification_status": "unverified",
            "reason": "Semantic mismatch: claim alleges unauthorized or privileged activity, but cited events contain no denied, blocked, or privilege-sensitive records.",
            "missing_event_ids": missing_ids,
        }

    # Semantic check 4: Prompt-injection claims require flagged events.
    if "injection" in claim_text and not injection_events:
        return {
            "verified": False,
            "verification_status": "unverified",
            "reason": "Semantic mismatch: claim alleges prompt injection, but cited events were not flagged for injection patterns.",
            "missing_event_ids": missing_ids,
        }

    # Semantic check 5: Reject Medium/High/Critical findings backed solely by benign normal events.
    if (
        (severity or "").capitalize() in {"Medium", "High", "Critical"}
        and not failed_events
        and not priv_events
        and not injection_events
    ):
        return {
            "verified": False,
            "verification_status": "unverified",
            "reason": "Semantic mismatch: elevated-severity incident cannot be supported solely by normal successful events.",
            "missing_event_ids": missing_ids,
        }

    # Compute deterministic evidence-grounded score cap so severity cannot be inflated.
    has_seq_fts = bool(failed_events and success_events and failed_events[0].timestamp <= success_events[-1].timestamp)
    distinct_fail_accounts = len({e.username for e in failed_events if e.username})
    if (priv_events and len(failed_events) >= 4) or (has_seq_fts and priv_events) or (
        len(failed_events) >= 5 and distinct_fail_accounts >= 3
    ):
        evidence_score_cap = 100
    elif len(failed_events) >= 5 or distinct_fail_accounts >= 3 or (priv_events and len(failed_events) >= 2):
        evidence_score_cap = 84
    elif len(failed_events) >= 3 or has_seq_fts or priv_events or injection_events:
        evidence_score_cap = 59
    else:
        evidence_score_cap = 24

    adjusted_obs_type = observation_type.strip().lower()
    if adjusted_obs_type not in {"confirmed", "suspected"}:
        adjusted_obs_type = "suspected"

    notes: list[str] = []
    if missing_ids:
        notes.append(f"Removed {len(missing_ids)} non-existent event ID(s).")
    if unmatched_ips:
        notes.append(f"Claimed IP(s) not present in cited events: {', '.join(unmatched_ips)}.")
    if unmatched_accounts:
        notes.append(f"Claimed account(s) not present in cited events: {', '.join(unmatched_accounts)}.")

    # Policy guardrail: inferential compromise/takeover claims cannot be marked confirmed without post-auth proof.
    if (
        adjusted_obs_type == "confirmed"
        and any(kw in claim_text for kw in _INFERENTIAL_CATEGORIES)
        and not priv_events
    ):
        adjusted_obs_type = "suspected"
        notes.append(
            "Downgraded from 'confirmed' to 'suspected': authentication anomalies alone "
            "do not confirm account compromise or breach."
        )

    status = "verified" if not (missing_ids or unmatched_ips or unmatched_accounts) else "partially_verified"
    return {
        "verified": True,
        "verification_status": status,
        "observation_type": adjusted_obs_type,
        "matched_events": matched_events,
        "missing_event_ids": missing_ids,
        "observed_ips": sorted(observed_ips),
        "observed_accounts": sorted(observed_accounts),
        "evidence_score_cap": evidence_score_cap,
        "notes": " ".join(notes) if notes else "All cited event IDs, entities, sequence, and semantics match log records.",
    }


def score_to_severity(score: int) -> SeverityLevel:
    """Convert numeric 0-100 risk score to Low/Medium/High/Critical."""
    if score >= 85:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def build_gemini_tool_declarations() -> list[types.Tool]:
    """Build Gemini FunctionDeclarations for all approved read-only investigation tools."""
    declarations = [
        types.FunctionDeclaration(
            name="threat_detection_tool",
            description=(
                "Detect repeated failed authentication attempts, unauthorized/denied access attempts, "
                "and suspicious authentication patterns within the uploaded dataset."
            ),
            parameters_json_schema={
                "type": "object",
                "properties": {
                    "min_failed_attempts": {
                        "type": "integer",
                        "description": "Minimum failed attempts in window to flag (default 3).",
                    },
                    "window_minutes": {
                        "type": "integer",
                        "description": "Sliding time window in minutes (default 15).",
                    },
                    "event_type_filter": {
                        "type": "string",
                        "description": "Optional event_type filter such as 'authentication'.",
                    },
                },
            },
        ),
        types.FunctionDeclaration(
            name="log_correlation_tool",
            description=(
                "Correlate related security events across timestamps, source IPs, usernames, and event types. "
                "Identifies failed logins followed by a successful login, multi-account targeting, and distributed attempts."
            ),
            parameters_json_schema={
                "type": "object",
                "properties": {
                    "source_ip": {
                        "type": "string",
                        "description": "Optional source IP to focus correlation on.",
                    },
                    "username": {
                        "type": "string",
                        "description": "Optional username to focus correlation on.",
                    },
                    "window_minutes": {
                        "type": "integer",
                        "description": "Correlation window in minutes (default 30).",
                    },
                },
            },
        ),
        types.FunctionDeclaration(
            name="ip_analysis_tool",
            description=(
                "Analyze source IP activity, event frequency, failure ratio, unique affected accounts, "
                "and behavioral flags strictly within the uploaded dataset."
            ),
            parameters_json_schema={
                "type": "object",
                "properties": {
                    "ip_address": {
                        "type": "string",
                        "description": "Optional specific IP address to inspect.",
                    },
                    "top_n": {
                        "type": "integer",
                        "description": "Maximum number of top IPs to profile (default 10).",
                    },
                },
            },
        ),
        types.FunctionDeclaration(
            name="risk_assessment_tool",
            description=(
                "Calculate transparent, evidence-based risk scores (0-100) and Low/Medium/High/Critical "
                "severity classification from observed security events."
            ),
            parameters_json_schema={
                "type": "object",
                "properties": {
                    "focus_ips": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional list of source IPs to scope the risk assessment.",
                    },
                    "focus_usernames": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional list of usernames to scope the risk assessment.",
                    },
                },
            },
        ),
        types.FunctionDeclaration(
            name="evidence_verification_tool",
            description=(
                "Verify that candidate findings and incident claims are supported by actual event_id records "
                "in the uploaded log dataset, rejecting unsupported claims."
            ),
            parameters_json_schema={
                "type": "object",
                "properties": {
                    "claims": {
                        "type": "array",
                        "description": "List of candidate findings to verify against real event IDs.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "title": {"type": "string"},
                                "category": {"type": "string"},
                                "observation_type": {
                                    "type": "string",
                                    "enum": ["confirmed", "suspected"],
                                },
                                "claimed_ips": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                },
                                "claimed_accounts": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                },
                                "claimed_window_minutes": {
                                    "type": "integer",
                                    "description": "Optional time window in minutes claimed for the activity.",
                                },
                                "supporting_event_ids": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                },
                            },
                            "required": ["title", "supporting_event_ids"],
                        },
                    }
                },
                "required": ["claims"],
            },
        ),
    ]
    return [types.Tool(function_declarations=declarations)]
