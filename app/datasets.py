"""Built-in synthetic demonstration dataset catalog and loader."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from app.schemas import DatasetCatalogItem, SeverityLevel

DATASETS_DIR = Path(__file__).resolve().parent.parent / "datasets"


@dataclass(frozen=True)
class DatasetMeta:
    dataset_id: str
    name: str
    filename: str
    file_format: Literal["csv", "json", "text"]
    description: str
    expected_severity: SeverityLevel


_DATASET_REGISTRY: dict[str, DatasetMeta] = {
    "normal_auth": DatasetMeta(
        dataset_id="normal_auth",
        name="Normal Authentication Activity",
        filename="normal_auth.csv",
        file_format="csv",
        description="Baseline corporate SSO, VPN, and scheduled backup authentications with a single benign password typo.",
        expected_severity="Low",
    ),
    "brute_force": DatasetMeta(
        dataset_id="brute_force",
        name="Brute-Force Authentication Attempts",
        filename="brute_force.json",
        file_format="json",
        description="Rapid repeated SSH login failures targeting admin.carter from 198.51.100.77 triggering rate-limiting.",
        expected_severity="High",
    ),
    "failed_then_success": DatasetMeta(
        dataset_id="failed_then_success",
        name="Failed Logins Followed by Success",
        filename="failed_then_success.log",
        file_format="text",
        description="Plain-text log showing four failed logins followed by a successful sign-in for bob.patel (requires verification).",
        expected_severity="Medium",
    ),
    "multi_account_spray": DatasetMeta(
        dataset_id="multi_account_spray",
        name="Suspicious Multi-Account Spraying",
        filename="multi_account_spray.json",
        file_format="json",
        description="Single source IP (203.0.113.150) probing six accounts and an admin portal within two minutes.",
        expected_severity="High",
    ),
    "mixed_activity": DatasetMeta(
        dataset_id="mixed_activity",
        name="Mixed Normal & Suspicious Activity",
        filename="mixed_activity.csv",
        file_format="csv",
        description="Combined normal logins, a service account failure-then-success + denied sudo attempt, and multi-account probing.",
        expected_severity="Critical",
    ),
}


def list_datasets() -> list[DatasetCatalogItem]:
    """Return metadata for all available synthetic demonstration datasets."""
    items: list[DatasetCatalogItem] = []
    for meta in _DATASET_REGISTRY.values():
        path = DATASETS_DIR / meta.filename
        if not path.exists():
            continue
        raw_text = path.read_text(encoding="utf-8")
        if meta.file_format == "csv":
            count = max(0, len([ln for ln in raw_text.splitlines() if ln.strip()]) - 1)
        elif meta.file_format == "text":
            count = len([ln for ln in raw_text.splitlines() if ln.strip() and not ln.strip().startswith("#")])
        else:
            import json

            count = len(json.loads(raw_text))
        items.append(
            DatasetCatalogItem(
                dataset_id=meta.dataset_id,
                name=meta.name,
                format=meta.file_format,
                description=meta.description,
                event_count=count,
                expected_severity=meta.expected_severity,
            )
        )
    return items


def load_dataset_bytes(dataset_id: str) -> tuple[DatasetMeta, bytes]:
    """Load raw bytes and metadata for a registered synthetic dataset."""
    meta = _DATASET_REGISTRY.get(dataset_id)
    if meta is None:
        raise KeyError(f"Unknown dataset '{dataset_id}'.")
    path = DATASETS_DIR / meta.filename
    if not path.exists():
        raise FileNotFoundError(f"Dataset file '{meta.filename}' is missing.")
    return meta, path.read_bytes()
