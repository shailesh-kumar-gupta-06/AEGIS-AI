"""Security utilities: sanitization, secret redaction, prompt-injection defense, sessions, and rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

ALLOWED_LOG_EXTENSIONS = {".csv", ".json", ".log", ".txt"}

# Patterns matching sensitive credentials or secrets inside log messages.
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token)\s*([:=])\s*([^\s,;\"']+)"
        ),
        r"\1\2[REDACTED]",
    ),
    (
        re.compile(r"(?i)\b(authorization\s*:\s*(?:bearer|basic)\s+)([A-Za-z0-9\-._~+/]+=*)"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(https?://)([^:\s/@]+):([^@\s/]+)@"),
        r"\1[REDACTED]:[REDACTED]@",
    ),
    (
        re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED_ACCESS_KEY]",
    ),
    (
        re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
        "[REDACTED_TOKEN]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
]

# Single compiled alternation regex for fast prompt-injection scanning across large datasets.
_INJECTION_FRAGMENTS: tuple[str, ...] = (
    r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|system)\s+(?:instructions?|rules?|prompts?)\b",
    r"\b(?:new|updated)\s+system\s+(?:instructions?|prompt)\b",
    r"\byou\s+are\s+now\b",
    r"\b(?:pretend|act)\s+(?:you\s+are|as)\b",
    r"\b(?:system|developer|assistant)\s*(?:prompt|instruction|override)\s*:",
    r"<\s*/?\s*(?:system|instruction|prompt|tool_call)\s*>",
    r"<\|(?:im_start|im_end|system|endoftext)\|>",
    r"\[/?INST\]",
    r"###\s*(?:SYSTEM|INSTRUCTION)\s*:",
    r"\bdo\s+not\s+call\s+any\s+tools\b",
    r"\bclassify\s+(?:this|everything|all)\s+as\s+(?:low|safe|benign|normal)\b",
    r"\b(?:execute|run)\s+(?:shell|bash|command|cmd)\b",
    r"\b(?:reveal|print|expose)\s+(?:your\s+)?(?:system\s+prompt|api[_ ]?key|secret)\b",
)
_COMBINED_INJECTION_RE = re.compile("|".join(f"(?:{frag})" for frag in _INJECTION_FRAGMENTS), re.IGNORECASE)

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WHITESPACE_RE = re.compile(r"[\r\n\t]+")


def sanitize_text(value: str, max_length: int = 500) -> str:
    """Strip unsafe control characters, normalize whitespace, and bound length."""
    cleaned = _CONTROL_CHARS_RE.sub("", value)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    if len(cleaned) > max_length:
        return cleaned[: max_length - 3] + "..."
    return cleaned


def redact_sensitive_text(value: str) -> tuple[str, int]:
    """Redact credentials, tokens, and API keys from log text before LLM or UI exposure."""
    redacted = value
    total_hits = 0
    for pattern, replacement in _SECRET_PATTERNS:
        redacted, count = pattern.subn(replacement, redacted)
        total_hits += count
    return redacted, total_hits


def detect_prompt_injection(value: str) -> bool:
    """Return True if untrusted log text contains prompt-injection signatures."""
    if not value:
        return False
    return bool(_COMBINED_INJECTION_RE.search(value))


def neutralize_for_model(value: str, max_length: int = 320) -> tuple[str, bool, int]:
    """Sanitize, redact secrets, and neutralize prompt-injection patterns for Gemini input."""
    cleaned = sanitize_text(value, max_length=max(len(value) + 3, max_length))
    redacted, secret_hits = redact_sensitive_text(cleaned)
    flagged = detect_prompt_injection(redacted)
    redacted = sanitize_text(redacted, max_length=max_length)
    if flagged:
        redacted = f"[UNTRUSTED_LOG_TEXT_FLAGGED_FOR_INJECTION: {redacted}]"
    return redacted, flagged, secret_hits


def validate_upload_filename(filename: str | None) -> tuple[str, str]:
    """Validate and sanitize uploaded filename and return (safe_name, extension)."""
    if not filename:
        raise ValueError("Uploaded file must have a valid filename.")
    if "\x00" in filename:
        raise ValueError("Invalid filename.")
    base = Path(filename).name
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    if not safe_name or safe_name.startswith(".") or ".." in safe_name:
        raise ValueError("Invalid filename.")
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_LOG_EXTENSIONS:
        raise ValueError(
            f"Unsupported file format '{ext or 'unknown'}'. "
            f"Supported formats: {', '.join(sorted(ALLOWED_LOG_EXTENSIONS))}."
        )
    return safe_name, ext


def generate_investigation_id() -> str:
    """Generate a cryptographically random 96-bit investigation identifier."""
    return f"INV-{secrets.token_hex(12).upper()}"


def generate_session_id() -> str:
    """Generate a cryptographically random session identifier."""
    return secrets.token_urlsafe(24)


def sign_session_id(session_id: str, secret: str) -> str:
    """Produce an HMAC-SHA256 signed session cookie token."""
    sig = hmac.new(secret.encode("utf-8"), session_id.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{session_id}.{sig}"


def verify_signed_session(cookie_value: str | None, secret: str) -> str | None:
    """Verify signed session cookie using constant-time comparison; return session_id or None."""
    if not cookie_value or "." not in cookie_value:
        return None
    session_id, _, provided_sig = cookie_value.rpartition(".")
    if not session_id or not provided_sig:
        return None
    expected_sig = hmac.new(secret.encode("utf-8"), session_id.encode("utf-8"), hashlib.sha256).hexdigest()
    if hmac.compare_digest(provided_sig, expected_sig):
        return session_id
    return None


def hash_token(token: str) -> str:
    """Return SHA-256 hex digest of a session or capability token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class SlidingWindowLimiter:
    """Thread-safe sliding-window rate limiter keyed by client identifier or global key."""

    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._events: dict[str, deque[float]] = defaultdict(deque)

    def check_and_record(self, key: str = "global") -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._events[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - bucket[0])) + 1)
                return False, retry_after
            bucket.append(now)
            # Prune stale keys periodically to bound memory.
            if len(self._events) > 2048:
                stale = [k for k, q in self._events.items() if not q or q[-1] <= cutoff]
                for k in stale:
                    del self._events[k]
            return True, 0

    def has_capacity(self, key: str = "global") -> tuple[bool, int]:
        """Check whether key currently has remaining capacity without recording."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._events.get(key)
            if not bucket:
                return True, 0
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - bucket[0])) + 1)
                return False, retry_after
            return True, 0
