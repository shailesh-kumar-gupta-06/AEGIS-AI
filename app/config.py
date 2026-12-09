"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
import secrets
from functools import lru_cache
from pathlib import Path
from pydantic import BaseModel, Field

_ENV_PATH = Path(__file__).resolve().parent.parent / ".env"
_EPHEMERAL_SESSION_SECRET = secrets.token_urlsafe(32)


def load_env_file(env_path: Path = _ENV_PATH) -> None:
    """Securely load key=value pairs from .env into os.environ without overwriting existing vars."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
            val = val[1:-1]
        if key:
            os.environ.setdefault(key, val)


class Settings(BaseModel):
    """Runtime settings for AEGIS AI."""

    app_name: str = "AEGIS AI"
    app_tagline: str = "Detect. Investigate. Verify. Respond."
    app_version: str = "1.0.0"

    gemini_api_key: str = Field(
        default_factory=lambda: os.getenv("GEMINI_API_KEY", "").strip(),
        repr=False,
    )
    gemini_model: str = Field(
        default_factory=lambda: os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip()
        or "gemini-3.5-flash-lite"
    )
    gemini_request_timeout_seconds: float = Field(
        default_factory=lambda: float(os.getenv("GEMINI_REQUEST_TIMEOUT_SECONDS", "25"))
    )

    session_secret: str = Field(
        default_factory=lambda: os.getenv("SESSION_SECRET", "").strip() or _EPHEMERAL_SESSION_SECRET,
        repr=False,
    )

    max_upload_bytes: int = Field(
        default_factory=lambda: int(os.getenv("MAX_UPLOAD_BYTES", str(2 * 1024 * 1024)))
    )
    max_log_entries: int = Field(
        default_factory=lambda: int(os.getenv("MAX_LOG_ENTRIES", "5000"))
    )
    max_tool_calls: int = Field(
        default_factory=lambda: int(os.getenv("MAX_TOOL_CALLS", "10"))
    )
    investigation_timeout_seconds: float = Field(
        default_factory=lambda: float(os.getenv("INVESTIGATION_TIMEOUT_SECONDS", "60"))
    )
    max_concurrent_investigations: int = Field(
        default_factory=lambda: int(os.getenv("MAX_CONCURRENT_INVESTIGATIONS", "3"))
    )
    max_stored_investigations: int = Field(
        default_factory=lambda: int(os.getenv("MAX_STORED_INVESTIGATIONS", "50"))
    )
    max_prompt_sample_events: int = Field(
        default_factory=lambda: int(os.getenv("MAX_PROMPT_SAMPLE_EVENTS", "15"))
    )

    rate_limit_max_requests: int = Field(
        default_factory=lambda: int(os.getenv("RATE_LIMIT_MAX_REQUESTS", "10"))
    )
    rate_limit_window_seconds: int = Field(
        default_factory=lambda: int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
    )
    global_gemini_max_calls: int = Field(
        default_factory=lambda: int(os.getenv("GLOBAL_GEMINI_MAX_CALLS", "150"))
    )
    global_gemini_window_seconds: int = Field(
        default_factory=lambda: int(os.getenv("GLOBAL_GEMINI_WINDOW_SECONDS", "3600"))
    )

    port: int = Field(default_factory=lambda: int(os.getenv("PORT", "8080")))
    host: str = Field(default_factory=lambda: os.getenv("HOST", "0.0.0.0"))
    log_level: str = Field(default_factory=lambda: os.getenv("LOG_LEVEL", "INFO"))

    @property
    def gemini_configured(self) -> bool:
        """Return True when a non-empty Gemini API key is configured."""
        return bool(self.gemini_api_key)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Load .env if present and return cached runtime settings."""
    load_env_file()
    return Settings()
