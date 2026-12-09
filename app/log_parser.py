"""Log parsing, validation, and normalization for CSV, JSON, and plain-text security logs."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any, Literal

from app.schemas import NormalizedLogEvent
from app.security import detect_prompt_injection, sanitize_text


class LogValidationError(ValueError):
    """Raised when an uploaded log file fails validation or parsing."""


# Documented plain-text log line pattern:
# Example:
# 2026-12-09T09:15:02Z id=EVT-1001 type=authentication src=203.0.113.45 dst=10.0.1.10 user=alice.chen action=login status=failed msg="Invalid password"
_TEXT_LINE_KV_RE = re.compile(r'(\w+)=(?:"([^"]*)"|(\S+))')
_ISO_PREFIX_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<rest>.+)$"
)

_STATUS_MAP = {
    "fail": "failed",
    "failed": "failed",
    "failure": "failed",
    "denied": "denied",
    "deny": "denied",
    "blocked": "blocked",
    "block": "blocked",
    "unauthorized": "denied",
    "error": "failed",
    "success": "success",
    "succeeded": "success",
    "ok": "success",
    "allow": "success",
    "allowed": "success",
    "accepted": "success",
}


def decode_log_bytes(raw_bytes: bytes, max_bytes: int) -> str:
    """Validate file size and decode UTF-8 log content safely."""
    if not raw_bytes or not raw_bytes.strip():
        raise LogValidationError("Uploaded file is empty.")
    if len(raw_bytes) > max_bytes:
        raise LogValidationError(
            f"File exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB "
            f"({max_bytes} bytes)."
        )
    if b"\x00" in raw_bytes:
        raise LogValidationError("Binary or null-byte content is not permitted in log files.")
    try:
        return raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise LogValidationError("Invalid file encoding. Logs must be valid UTF-8 text.") from exc


def _parse_timestamp(raw_ts: Any, row_idx: int) -> datetime:
    """Parse ISO-8601 or common log timestamp strings into UTC-aware datetime."""
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        raise LogValidationError(f"Record {row_idx}: missing required 'timestamp' field.")
    ts_str = raw_ts.strip()
    try:
        dt = datetime.fromisoformat(ts_str)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.strptime(ts_str, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    raise LogValidationError(
        f"Record {row_idx}: invalid timestamp '{sanitize_text(str(raw_ts), 64)}'. Use ISO-8601 format."
    )


def _validate_ip(raw_ip: Any, field_name: str, row_idx: int, required: bool = False) -> str | None:
    """Validate IPv4/IPv6 addresses safely."""
    if raw_ip is None or str(raw_ip).strip() == "":
        if required:
            raise LogValidationError(f"Record {row_idx}: missing required '{field_name}' field.")
        return None
    candidate = str(raw_ip).strip()
    if candidate in {"-", "N/A", "n/a", "null", "None"}:
        if required:
            raise LogValidationError(f"Record {row_idx}: missing required '{field_name}' field.")
        return None
    try:
        ipaddress.ip_address(candidate)
        return candidate
    except ValueError as exc:
        raise LogValidationError(
            f"Record {row_idx}: invalid IP address '{sanitize_text(candidate, 64)}' in '{field_name}'."
        ) from exc


def _normalize_status(raw_status: Any, row_idx: int) -> str:
    if raw_status is None or str(raw_status).strip() == "":
        raise LogValidationError(f"Record {row_idx}: missing required 'status' field.")
    key = sanitize_text(str(raw_status), 40).lower()
    return _STATUS_MAP.get(key, key)


def _normalize_record(
    record: dict[str, Any],
    row_idx: int,
    source_format: Literal["csv", "json", "text"],
    seen_ids: set[str],
) -> NormalizedLogEvent:
    """Normalize a raw dict record into a validated NormalizedLogEvent."""
    if not isinstance(record, dict):
        raise LogValidationError(f"Record {row_idx}: expected an object/key-value record.")

    # Support common field aliases while preserving original_event_id.
    raw_id = record.get("event_id") or record.get("id") or record.get("eventId")
    original_id = sanitize_text(str(raw_id), 80) if raw_id not in (None, "") else None
    if original_id and original_id not in seen_ids:
        event_id = original_id
    elif original_id:
        event_id = f"{original_id}~{row_idx}"
    else:
        event_id = f"LOG-{row_idx:05d}"
    seen_ids.add(event_id)

    timestamp = _parse_timestamp(
        record.get("timestamp") or record.get("time") or record.get("@timestamp"),
        row_idx,
    )
    source_ip = _validate_ip(
        record.get("source_ip") or record.get("src_ip") or record.get("src") or record.get("ip"),
        "source_ip",
        row_idx,
        required=True,
    )
    assert source_ip is not None
    destination_ip = _validate_ip(
        record.get("destination_ip") or record.get("dst_ip") or record.get("dst"),
        "destination_ip",
        row_idx,
        required=False,
    )

    raw_user = record.get("username") or record.get("user") or record.get("account")
    username = (
        sanitize_text(str(raw_user), 80)
        if raw_user not in (None, "", "-", "N/A", "null")
        else None
    )

    raw_event_type = record.get("event_type") or record.get("type") or record.get("category")
    if not raw_event_type or not str(raw_event_type).strip():
        raise LogValidationError(f"Record {row_idx}: missing required 'event_type' field.")
    event_type = sanitize_text(str(raw_event_type), 64).lower()

    raw_action = record.get("action") or record.get("event_action")
    if not raw_action or not str(raw_action).strip():
        raise LogValidationError(f"Record {row_idx}: missing required 'action' field.")
    action = sanitize_text(str(raw_action), 64).lower()

    status = _normalize_status(record.get("status") or record.get("outcome"), row_idx)

    raw_msg = record.get("message") or record.get("msg") or record.get("details") or ""
    message = sanitize_text(str(raw_msg), 500)
    if not message:
        message = f"{event_type}:{action} ({status})"

    injection_flagged = detect_prompt_injection(f"{message} {username or ''} {event_type} {action}")

    return NormalizedLogEvent(
        event_id=event_id,
        original_event_id=original_id,
        timestamp=timestamp,
        source_ip=source_ip,
        destination_ip=destination_ip,
        username=username,
        event_type=event_type,
        action=action,
        status=status,
        message=message,
        source_format=source_format,
        prompt_injection_flagged=injection_flagged,
    )


def _parse_csv_logs(text: str, max_entries: int) -> list[NormalizedLogEvent]:
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise LogValidationError("CSV file is missing a header row.")
    normalized_headers = {h.strip().lower() for h in reader.fieldnames if h}
    if not normalized_headers:
        raise LogValidationError("CSV header contains no valid columns.")

    events: list[NormalizedLogEvent] = []
    seen_ids: set[str] = set()
    for idx, row in enumerate(reader, start=1):
        if idx > max_entries:
            raise LogValidationError(
                f"Log dataset exceeds maximum limit of {max_entries} entries."
            )
        if None in row:
            raise LogValidationError(f"Record {idx}: malformed CSV column count.")
        clean_row = {
            k.strip().lower(): (v.strip() if isinstance(v, str) else v)
            for k, v in row.items()
            if k is not None
        }
        events.append(_normalize_record(clean_row, idx, "csv", seen_ids))

    if not events:
        raise LogValidationError("CSV file contains headers but zero log records.")
    return events


def _parse_json_logs(text: str, max_entries: int) -> list[NormalizedLogEvent]:
    stripped = text.strip()
    try:
        parsed = json.loads(stripped)
    except RecursionError as exc:
        raise LogValidationError("Malformed JSON: nesting depth exceeded.") from exc
    except json.JSONDecodeError as exc:
        # Also support NDJSON (one JSON object per line).
        lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
        if len(lines) > 1:
            records = []
            for idx, line in enumerate(lines, start=1):
                if idx > max_entries:
                    raise LogValidationError(
                        f"Log dataset exceeds maximum limit of {max_entries} entries."
                    ) from exc
                try:
                    obj = json.loads(line)
                except (json.JSONDecodeError, RecursionError) as line_exc:
                    msg = line_exc.msg if isinstance(line_exc, json.JSONDecodeError) else "nesting depth exceeded"
                    raise LogValidationError(f"Malformed JSON on line {idx}: {msg}.") from line_exc
                records.append(obj)
            parsed = records
        else:
            raise LogValidationError(f"Malformed JSON input: {exc.msg}.") from exc

    if isinstance(parsed, dict):
        if isinstance(parsed.get("events"), list):
            records = parsed["events"]
        elif isinstance(parsed.get("logs"), list):
            records = parsed["logs"]
        else:
            raise LogValidationError(
                "JSON object must contain an 'events' or 'logs' array, or be a JSON array."
            )
    elif isinstance(parsed, list):
        records = parsed
    else:
        raise LogValidationError("JSON input must be an array of log objects.")

    if not records:
        raise LogValidationError("JSON log array is empty.")
    if len(records) > max_entries:
        raise LogValidationError(
            f"Log dataset exceeds maximum limit of {max_entries} entries."
        )

    seen_ids: set[str] = set()
    return [
        _normalize_record(
            {str(k).strip().lower(): v for k, v in rec.items()} if isinstance(rec, dict) else rec,
            idx,
            "json",
            seen_ids,
        )
        for idx, rec in enumerate(records, start=1)
    ]


def _parse_text_logs(text: str, max_entries: int) -> list[NormalizedLogEvent]:
    """Parse documented plain-text log format:
    `<ISO8601_TIMESTAMP> id=<EVENT_ID> type=<TYPE> src=<IP> [dst=<IP>] [user=<USER>] action=<ACTION> status=<STATUS> msg="<MESSAGE>"`
    Lines starting with `#` are treated as comments and skipped.
    """
    events: list[NormalizedLogEvent] = []
    seen_ids: set[str] = set()
    record_num = 0
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        record_num += 1
        if record_num > max_entries:
            raise LogValidationError(
                f"Log dataset exceeds maximum limit of {max_entries} entries."
            )
        match = _ISO_PREFIX_RE.match(line)
        if not match:
            raise LogValidationError(
                f"Line {line_no}: does not match documented plain-text format "
                "'<ISO8601_TIMESTAMP> key=value ...'."
            )
        kv_pairs = _TEXT_LINE_KV_RE.findall(match.group("rest"))
        if not kv_pairs:
            raise LogValidationError(
                f"Line {line_no}: expected key=value pairs after timestamp."
            )
        record: dict[str, Any] = {"timestamp": match.group("ts")}
        for key, quoted_val, bare_val in kv_pairs:
            record[key.lower()] = quoted_val if quoted_val != "" else bare_val
        events.append(_normalize_record(record, record_num, "text", seen_ids))

    if not events:
        raise LogValidationError("Plain-text log file contains no log records.")
    return events


def parse_logs(
    raw_bytes: bytes,
    file_format: Literal["csv", "json", "text"],
    max_bytes: int,
    max_entries: int,
) -> list[NormalizedLogEvent]:
    """Validate, decode, parse, and sort normalized security logs chronologically."""
    text = decode_log_bytes(raw_bytes, max_bytes=max_bytes)
    if file_format == "csv":
        events = _parse_csv_logs(text, max_entries=max_entries)
    elif file_format == "json":
        events = _parse_json_logs(text, max_entries=max_entries)
    elif file_format == "text":
        events = _parse_text_logs(text, max_entries=max_entries)
    else:
        raise LogValidationError(f"Unsupported format: {file_format}")

    events.sort(key=lambda ev: ev.timestamp)
    return events
