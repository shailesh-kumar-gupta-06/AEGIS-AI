"""FastAPI application serving the AEGIS AI API and frontend dashboard."""

from __future__ import annotations

import asyncio
import hmac
import json
import secrets
from collections import OrderedDict
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from app.agent import AgentConfigurationError, AgentExecutionError, GeminiInvestigationAgent
from app.config import Settings, get_settings
from app.datasets import list_datasets, load_dataset_bytes
from app.log_parser import LogValidationError, parse_logs
from app.schemas import (
    DatasetCatalogItem,
    HumanReviewRequest,
    HumanReviewState,
    InvestigationReport,
    InvestigationStateResponse,
    InvestigationStatus,
    NormalizedLogEvent,
    SampleInvestigationRequest,
    ToolExecutionRecord,
)
from app.security import (
    SlidingWindowLimiter,
    generate_investigation_id,
    generate_session_id,
    hash_token,
    redact_sensitive_text,
    sanitize_text,
    sign_session_id,
    validate_upload_filename,
    verify_signed_session,
)
from app.tools import LogDatasetIndex

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
SESSION_COOKIE_NAME = "aegis_session"

_EXT_TO_FORMAT: dict[str, Literal["csv", "json", "text"]] = {
    ".csv": "csv",
    ".json": "json",
    ".log": "text",
    ".txt": "text",
}


@dataclass
class InvestigationEntry:
    investigation_id: str
    dataset_name: str
    status: InvestigationStatus
    progress_message: str
    logs_analyzed: int
    index: LogDatasetIndex
    owner_session_hash: str
    access_token_hash: str
    tool_executions: list[ToolExecutionRecord] = field(default_factory=list)
    report: InvestigationReport | None = None
    error_message: str | None = None


class InvestigationStore:
    """Bounded in-memory store for recent investigations."""

    def __init__(self, max_items: int = 50) -> None:
        self._max_items = max_items
        self._entries: OrderedDict[str, InvestigationEntry] = OrderedDict()

    def add(self, entry: InvestigationEntry) -> None:
        self._entries[entry.investigation_id] = entry
        self._entries.move_to_end(entry.investigation_id)
        while len(self._entries) > self._max_items:
            self._entries.popitem(last=False)

    def get(self, investigation_id: str) -> InvestigationEntry | None:
        return self._entries.get(investigation_id)


def create_app(
    settings: Settings | None = None,
    agent: GeminiInvestigationAgent | None = None,
) -> FastAPI:
    """Application factory enabling clean test isolation and dependency injection."""
    cfg = settings or get_settings()

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        application.state.settings = cfg
        application.state.agent = agent or GeminiInvestigationAgent(cfg)
        application.state.store = InvestigationStore(max_items=cfg.max_stored_investigations)
        application.state.semaphore = asyncio.Semaphore(cfg.max_concurrent_investigations)
        application.state.rate_limiter = SlidingWindowLimiter(
            max_requests=cfg.rate_limit_max_requests,
            window_seconds=cfg.rate_limit_window_seconds,
        )
        application.state.quota_limiter = SlidingWindowLimiter(
            max_requests=cfg.global_gemini_max_calls,
            window_seconds=cfg.global_gemini_window_seconds,
        )
        application.state.tasks = set()
        yield
        for task in list(application.state.tasks):
            task.cancel()

    app = FastAPI(
        title=cfg.app_name,
        description=cfg.app_tagline,
        version=cfg.app_version,
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.agent = agent or GeminiInvestigationAgent(cfg)
    app.state.store = InvestigationStore(max_items=cfg.max_stored_investigations)
    app.state.semaphore = asyncio.Semaphore(cfg.max_concurrent_investigations)
    app.state.rate_limiter = SlidingWindowLimiter(
        max_requests=cfg.rate_limit_max_requests,
        window_seconds=cfg.rate_limit_window_seconds,
    )
    app.state.quota_limiter = SlidingWindowLimiter(
        max_requests=cfg.global_gemini_max_calls,
        window_seconds=cfg.global_gemini_window_seconds,
    )
    app.state.tasks = set()

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'"
        )
        if request.url.path.startswith(("/api/investigations", "/api/investigate")):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(status_code=500, content={"detail": "Internal server error."})

    if FRONTEND_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def serve_dashboard(request: Request) -> Response:
        index_path = FRONTEND_DIR / "index.html"
        if not index_path.exists():
            raise HTTPException(status_code=404, detail="Frontend dashboard not found.")
        resp = FileResponse(index_path)
        session_id = verify_signed_session(
            request.cookies.get(SESSION_COOKIE_NAME), cfg.session_secret
        )
        if session_id is None:
            new_sid = generate_session_id()
            _set_session_cookie(resp, new_sid, cfg.session_secret, request)
        return resp

    @app.get("/health")
    async def health_check(request: Request) -> dict[str, Any]:
        app_cfg: Settings = request.app.state.settings
        active_agent: GeminiInvestigationAgent = request.app.state.agent
        return {
            "status": "ok",
            "app": app_cfg.app_name,
            "tagline": app_cfg.app_tagline,
            "version": app_cfg.app_version,
            "gemini_configured": app_cfg.gemini_configured or active_agent._injected_client is not None,
            "model": app_cfg.gemini_model,
        }

    @app.get("/api/datasets", response_model=list[DatasetCatalogItem])
    async def get_datasets() -> list[DatasetCatalogItem]:
        return list_datasets()

    @app.get("/api/datasets/{dataset_id}/preview")
    async def preview_dataset(dataset_id: str, request: Request) -> dict[str, Any]:
        app_cfg: Settings = request.app.state.settings
        try:
            meta, raw_bytes = load_dataset_bytes(dataset_id)
        except (KeyError, FileNotFoundError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        events = parse_logs(
            raw_bytes,
            file_format=meta.file_format,
            max_bytes=app_cfg.max_upload_bytes,
            max_entries=app_cfg.max_log_entries,
        )
        return {
            "dataset_id": meta.dataset_id,
            "name": meta.name,
            "format": meta.file_format,
            "total_events": len(events),
            "preview_events": [_safe_event_dict(ev) for ev in events[:15]],
        }

    @app.post("/api/investigate/upload", response_model=InvestigationStateResponse)
    async def investigate_upload(
        request: Request,
        file: UploadFile = File(...),
        sync: bool = Query(default=False),
    ) -> JSONResponse:
        app_cfg: Settings = request.app.state.settings
        _ensure_agent_ready(request.app.state.agent, app_cfg)
        _enforce_rate_and_quota(request)

        # Reject declared oversized Content-Length early before buffering multipart data.
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > app_cfg.max_upload_bytes + 65536:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Request exceeds maximum upload size of {app_cfg.max_upload_bytes} bytes.",
                    )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Invalid Content-Length header.") from exc

        try:
            safe_name, ext = validate_upload_filename(file.filename)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        raw_bytes = await file.read(app_cfg.max_upload_bytes + 1)
        await file.close()
        if len(raw_bytes) > app_cfg.max_upload_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"File exceeds maximum allowed size of {app_cfg.max_upload_bytes} bytes.",
            )

        file_format = _EXT_TO_FORMAT[ext]
        try:
            events = parse_logs(
                raw_bytes,
                file_format=file_format,
                max_bytes=app_cfg.max_upload_bytes,
                max_entries=app_cfg.max_log_entries,
            )
        except LogValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return await _start_investigation(
            request=request,
            dataset_name=safe_name,
            events=events,
            sync=sync,
        )

    @app.post("/api/investigate/sample", response_model=InvestigationStateResponse)
    async def investigate_sample(
        payload: SampleInvestigationRequest,
        request: Request,
        sync: bool = Query(default=False),
    ) -> JSONResponse:
        app_cfg: Settings = request.app.state.settings
        _ensure_agent_ready(request.app.state.agent, app_cfg)
        _enforce_rate_and_quota(request)

        try:
            meta, raw_bytes = load_dataset_bytes(payload.dataset_id)
        except (KeyError, FileNotFoundError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        try:
            events = parse_logs(
                raw_bytes,
                file_format=meta.file_format,
                max_bytes=app_cfg.max_upload_bytes,
                max_entries=app_cfg.max_log_entries,
            )
        except LogValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return await _start_investigation(
            request=request,
            dataset_name=meta.name,
            events=events,
            sync=sync,
        )

    @app.get("/api/investigations/{investigation_id}", response_model=InvestigationStateResponse)
    async def get_investigation_status(investigation_id: str, request: Request) -> InvestigationStateResponse:
        entry = _get_authorized_entry(request, investigation_id)
        return _to_state_response(entry)

    @app.get("/api/investigations/{investigation_id}/evidence")
    async def inspect_evidence(
        investigation_id: str,
        request: Request,
        event_ids: str = Query(default=""),
    ) -> dict[str, Any]:
        entry = _get_authorized_entry(request, investigation_id)
        requested = [eid.strip() for eid in event_ids.split(",") if eid.strip()][:100]
        matched: list[dict[str, Any]] = []
        missing: list[str] = []

        if requested:
            seen: set[str] = set()
            for eid in requested:
                ev = entry.index.events_by_id.get(eid)
                if ev is None:
                    missing.append(eid)
                elif ev.event_id not in seen:
                    matched.append(_safe_event_dict(ev))
                    seen.add(ev.event_id)
        else:
            matched = [_safe_event_dict(ev) for ev in entry.index.events[:50]]

        return {
            "investigation_id": investigation_id,
            "count": len(matched),
            "events": matched,
            "missing_event_ids": missing,
        }

    @app.post("/api/investigations/{investigation_id}/review", response_model=HumanReviewState)
    async def submit_human_review(
        investigation_id: str,
        payload: HumanReviewRequest,
        request: Request,
    ) -> HumanReviewState:
        entry = _get_authorized_entry(request, investigation_id)
        if entry.report is None or entry.status == "failed":
            raise HTTPException(
                status_code=409,
                detail="Investigation must finish before recording human review.",
            )
        review = HumanReviewState(
            status=payload.status,
            reviewer=sanitize_text(payload.reviewer, 80),
            notes=sanitize_text(payload.notes, 1000),
            updated_at=datetime.now(timezone.utc),
        )
        entry.report.human_review = review
        return review

    @app.get("/api/investigations/{investigation_id}/report")
    async def download_report(investigation_id: str, request: Request) -> Response:
        entry = _get_authorized_entry(request, investigation_id)
        if entry.report is None or entry.status == "failed":
            raise HTTPException(status_code=409, detail="Report is not available.")
        payload = json.dumps(entry.report.model_dump(mode="json"), indent=2)
        safe_id = sanitize_text(investigation_id, 40)
        return Response(
            content=payload,
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="aegis-report-{safe_id}.json"'
            },
        )

    return app


def _set_session_cookie(response: Response, session_id: str, secret: str, request: Request) -> None:
    signed = sign_session_id(session_id, secret)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=signed,
        httponly=True,
        samesite="lax",
        secure=request.url.scheme == "https",
        path="/",
    )


def _client_ip(request: Request) -> str:
    """Use direct peer address only; never trust arbitrary X-Forwarded-For headers."""
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _enforce_rate_and_quota(request: Request) -> None:
    rate_limiter: SlidingWindowLimiter = request.app.state.rate_limiter
    quota_limiter: SlidingWindowLimiter = request.app.state.quota_limiter

    allowed_client, retry_client = rate_limiter.check_and_record(_client_ip(request))
    if not allowed_client:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded for this client. Please wait before starting another investigation.",
            headers={"Retry-After": str(retry_client)},
        )

    has_quota, retry_quota = quota_limiter.has_capacity("gemini_global")
    if not has_quota:
        raise HTTPException(
            status_code=429,
            detail="Global Gemini API investigation quota reached. Please try again later.",
            headers={"Retry-After": str(retry_quota)},
        )


def _ensure_agent_ready(active_agent: GeminiInvestigationAgent, cfg: Settings) -> None:
    if active_agent._injected_client is None and not cfg.gemini_configured:
        raise HTTPException(
            status_code=503,
            detail=(
                "Gemini API key is not configured on the server. "
                "Set the GEMINI_API_KEY environment variable to execute autonomous investigations."
            ),
        )


def _get_authorized_entry(request: Request, investigation_id: str) -> InvestigationEntry:
    store: InvestigationStore = request.app.state.store
    cfg: Settings = request.app.state.settings
    entry = store.get(investigation_id)
    if entry is None:
        raise HTTPException(status_code=404, detail=f"Investigation '{investigation_id}' not found.")

    session_id = verify_signed_session(request.cookies.get(SESSION_COOKIE_NAME), cfg.session_secret)
    if session_id is not None and hmac.compare_digest(hash_token(session_id), entry.owner_session_hash):
        return entry

    cap_token = request.headers.get("x-investigation-token", "").strip()
    if cap_token and hmac.compare_digest(hash_token(cap_token), entry.access_token_hash):
        return entry

    raise HTTPException(status_code=403, detail="Not authorized to access this investigation.")


def _safe_event_dict(ev: NormalizedLogEvent) -> dict[str, Any]:
    redacted_msg, _ = redact_sensitive_text(ev.message)
    return {
        "event_id": ev.event_id,
        "original_event_id": ev.original_event_id,
        "timestamp": ev.timestamp.isoformat(),
        "source_ip": ev.source_ip,
        "destination_ip": ev.destination_ip,
        "username": ev.username,
        "event_type": ev.event_type,
        "action": ev.action,
        "status": ev.status,
        "message": redacted_msg,
        "prompt_injection_flagged": ev.prompt_injection_flagged,
    }


def _to_state_response(entry: InvestigationEntry) -> InvestigationStateResponse:
    return InvestigationStateResponse(
        investigation_id=entry.investigation_id,
        status=entry.status,
        dataset_name=entry.dataset_name,
        progress_message=entry.progress_message,
        logs_analyzed=entry.logs_analyzed,
        tool_executions=list(entry.tool_executions),
        report=entry.report,
        error_message=entry.error_message,
    )


async def _run_investigation_entry(app: FastAPI, entry: InvestigationEntry) -> None:
    semaphore: asyncio.Semaphore = app.state.semaphore
    agent: GeminiInvestigationAgent = app.state.agent
    quota_limiter: SlidingWindowLimiter = app.state.quota_limiter

    async with semaphore:
        entry.status = "running"
        entry.progress_message = "Starting autonomous Gemini investigation..."

        def on_progress(msg: str) -> None:
            entry.progress_message = msg

        def on_tool(record: ToolExecutionRecord) -> None:
            entry.tool_executions.append(record)

        def reserve_gemini_call() -> None:
            ok, _ = quota_limiter.check_and_record("gemini_global")
            if not ok:
                raise AgentExecutionError(
                    "Global Gemini API investigation quota reached. Please try again later."
                )

        try:
            report = await asyncio.to_thread(
                agent.investigate,
                investigation_id=entry.investigation_id,
                dataset_name=entry.dataset_name,
                index=entry.index,
                on_progress=on_progress,
                on_tool_execution=on_tool,
                quota_reserve=reserve_gemini_call,
            )
            entry.report = report
            entry.status = report.status
            if report.status == "incomplete":
                entry.progress_message = (
                    f"Investigation incomplete (budget reached): {len(report.incidents)} verified incident(s), "
                    f"severity {report.overall_severity}."
                )
            else:
                entry.progress_message = (
                    f"Investigation complete: {len(report.incidents)} verified incident(s), "
                    f"severity {report.overall_severity}."
                )
        except (AgentConfigurationError, AgentExecutionError) as exc:
            entry.report = None
            entry.status = "failed"
            entry.error_message = str(exc)
            entry.progress_message = "Investigation failed."
        except Exception:
            entry.report = None
            entry.status = "failed"
            entry.error_message = "Unexpected internal error during investigation."
            entry.progress_message = "Investigation failed."


async def _start_investigation(
    *,
    request: Request,
    dataset_name: str,
    events: list[NormalizedLogEvent],
    sync: bool,
) -> JSONResponse:
    app: FastAPI = request.app
    cfg: Settings = app.state.settings
    session_id = verify_signed_session(request.cookies.get(SESSION_COOKIE_NAME), cfg.session_secret)
    issued_new_cookie = False
    if session_id is None:
        session_id = generate_session_id()
        issued_new_cookie = True

    access_token = secrets.token_urlsafe(24)
    inv_id = generate_investigation_id()
    entry = InvestigationEntry(
        investigation_id=inv_id,
        dataset_name=dataset_name,
        status="queued",
        progress_message="Queued for autonomous investigation...",
        logs_analyzed=len(events),
        index=LogDatasetIndex(events),
        owner_session_hash=hash_token(session_id),
        access_token_hash=hash_token(access_token),
    )
    app.state.store.add(entry)

    if sync:
        await _run_investigation_entry(app, entry)
        status_code = 200 if entry.status in {"completed", "incomplete"} else 502
        resp = JSONResponse(
            status_code=status_code,
            content=_to_state_response(entry).model_dump(mode="json"),
            headers={"X-Investigation-Token": access_token},
        )
    else:
        task = asyncio.create_task(_run_investigation_entry(app, entry))
        app.state.tasks.add(task)
        task.add_done_callback(app.state.tasks.discard)
        resp = JSONResponse(
            status_code=202,
            content=_to_state_response(entry).model_dump(mode="json"),
            headers={"X-Investigation-Token": access_token},
        )

    if issued_new_cookie:
        _set_session_cookie(resp, session_id, cfg.session_secret, request)
    return resp


app = create_app()
