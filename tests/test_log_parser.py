"""Unit tests for log parsing, validation, normalization, and error handling."""

from __future__ import annotations

import json
import pytest

from app.datasets import load_dataset_bytes
from app.log_parser import LogValidationError, parse_logs
from app.security import validate_upload_filename


def test_parse_valid_csv_preserves_original_event_id():
    _, raw = load_dataset_bytes("normal_auth")
    events = parse_logs(raw, file_format="csv", max_bytes=1024 * 1024, max_entries=500)
    assert len(events) == 10
    assert events[0].event_id == "NORM-001"
    assert events[0].original_event_id == "NORM-001"
    assert events[0].source_ip == "192.0.2.10"
    assert events[0].username == "alice.chen"


def test_parse_valid_json_and_ndjson():
    _, raw = load_dataset_bytes("brute_force")
    events = parse_logs(raw, file_format="json", max_bytes=1024 * 1024, max_entries=500)
    assert len(events) == 9
    assert events[0].event_id == "BF-001"
    assert events[-1].status == "success"

    ndjson = "\n".join(
        json.dumps(item)
        for item in json.loads(raw.decode("utf-8"))[:3]
    ).encode("utf-8")
    nd_events = parse_logs(ndjson, file_format="json", max_bytes=1024 * 1024, max_entries=500)
    assert len(nd_events) == 3


def test_parse_valid_plain_text_log():
    _, raw = load_dataset_bytes("failed_then_success")
    events = parse_logs(raw, file_format="text", max_bytes=1024 * 1024, max_entries=500)
    assert len(events) == 6
    assert events[0].event_id == "FTS-001"
    assert events[4].status == "success"
    assert events[4].username == "bob.patel"


def test_malformed_files_and_invalid_encoding():
    with pytest.raises(LogValidationError, match="empty"):
        parse_logs(b"   \n", file_format="csv", max_bytes=1024, max_entries=100)

    with pytest.raises(LogValidationError, match="UTF-8"):
        parse_logs(b"\xff\xfe\xfa\xfb", file_format="json", max_bytes=1024, max_entries=100)

    with pytest.raises(LogValidationError, match="Malformed JSON"):
        parse_logs(b"{not-valid-json", file_format="json", max_bytes=1024, max_entries=100)

    with pytest.raises(LogValidationError, match="invalid IP"):
        bad_csv = (
            b"timestamp,source_ip,event_type,action,status,message\n"
            b"2026-12-09T00:00:00Z,999.999.999.999,authentication,login,failed,bad ip\n"
        )
        parse_logs(bad_csv, file_format="csv", max_bytes=1024, max_entries=100)

    with pytest.raises(LogValidationError, match="documented plain-text format"):
        parse_logs(b"not a timestamped line\n", file_format="text", max_bytes=1024, max_entries=100)


def test_unsupported_file_formats():
    for bad_name in ("payload.exe", "script.sh", "notes.pdf", ".hidden"):
        with pytest.raises(ValueError):
            validate_upload_filename(bad_name)

    safe, ext = validate_upload_filename("../../weird name.CSV")
    assert ext == ".csv"
    assert "/" not in safe


def test_oversized_upload_and_entry_limit():
    _, raw = load_dataset_bytes("normal_auth")
    with pytest.raises(LogValidationError, match="maximum allowed size"):
        parse_logs(raw, file_format="csv", max_bytes=50, max_entries=100)

    with pytest.raises(LogValidationError, match="maximum limit"):
        parse_logs(raw, file_format="csv", max_bytes=1024 * 1024, max_entries=5)
