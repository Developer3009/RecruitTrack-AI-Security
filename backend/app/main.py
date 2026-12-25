import asyncio
import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import threading
import time
import uuid
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import unquote, urlencode
from uuid import UUID

import httpx
from cryptography.fernet import Fernet, InvalidToken
from fastapi import FastAPI, HTTPException, UploadFile, File, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from app.detector import DetectorConfigurationError, get_detector
from app.ingestion import bounded_chunks, extract_text
from app.llm_adapters import NvidiaWriter
from app.agent.checkpoints import CheckpointStore
from app.agent.runtime import AgentRuntime
from app.agent.tracing import AgentTrace
from app.model_router import ModelRouter
from app.tool_registry import ToolSpec
from app.mail_providers import (
    exchange_gmail_code,
    exchange_google_login_code,
    exchange_microsoft_code,
    gmail_authorize_url,
    gmail_user_profile,
    google_login_authorize_url,
    microsoft_authorize_url,
)
from app.mail_sync import (
    MailboxError,
    create_applicant_application,
    disconnect_gmail,
    gmail_connection_status,
    load_gmail_account,
    save_gmail_account,
    sync_gmail,
)

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./recruittrack.db")
if DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace(
        "postgresql://", "postgresql+psycopg://", 1
    )
SECRET_KEY = os.getenv("JWT_SECRET", "")
DEMO_MODE = os.getenv("DEMO_MODE", "false").strip().lower() in {"1", "true", "yes"}
READER_BACKEND = os.getenv("READER_BACKEND", "deterministic").strip().lower()
FRONTEND_URL = os.getenv("FRONTEND_URL", "http://localhost:5173").rstrip("/")
UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", "./private_uploads"))
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
GMAIL_SYNC_INTERVAL_SECONDS = int(os.getenv("GMAIL_SYNC_INTERVAL_SECONDS", "900"))
GMAIL_INITIAL_SYNC_DAYS = int(os.getenv("GMAIL_INITIAL_SYNC_DAYS", "30"))
GOOGLE_PUBLIC_SIGNUP_ENABLED = os.getenv(
    "GOOGLE_PUBLIC_SIGNUP_ENABLED", "false"
).strip().lower() in {"1", "true", "yes"}
GOOGLE_ALLOWED_DOMAINS = frozenset(
    domain.strip().lower()
    for domain in os.getenv("GOOGLE_ALLOWED_DOMAINS", "").split(",")
    if domain.strip()
)
MONITORING_RETENTION_DAYS = 30
MONITORING_EVENT_RATE_LIMIT = 120
MONITORING_ISSUE_RATE_LIMIT = 10
MONITORING_RATE_WINDOW_SECONDS = 60
_monitoring_rate_lock = threading.Lock()
_monitoring_rate_buckets: dict[tuple[str, str], deque[float]] = defaultdict(deque)

AUTH_RATE_LIMIT = 5
AUTH_RATE_WINDOW_SECONDS = 900
_auth_rate_lock = threading.Lock()
_auth_rate_buckets: dict[str, deque[float]] = defaultdict(deque)


def enforce_auth_rate_limit(identifier: str) -> None:
    now = time.monotonic()
    cutoff = now - AUTH_RATE_WINDOW_SECONDS
    with _auth_rate_lock:
        timestamps = _auth_rate_buckets[identifier]
        while timestamps and timestamps[0] < cutoff:
            timestamps.popleft()
        if len(timestamps) >= AUTH_RATE_LIMIT:
            raise HTTPException(429, "Too many authentication attempts; please try again later.")
def record_auth_failure(identifier: str) -> None:
    now = time.monotonic()
    cutoff = now - AUTH_RATE_WINDOW_SECONDS
    with _auth_rate_lock:
        timestamps = _auth_rate_buckets[identifier]
        while timestamps and timestamps[0] < cutoff:
            timestamps.popleft()
        timestamps.append(now)
if not 60 <= GMAIL_SYNC_INTERVAL_SECONDS <= 86400:
    raise RuntimeError("GMAIL_SYNC_INTERVAL_SECONDS must be between 60 and 86400.")
if not 1 <= GMAIL_INITIAL_SYNC_DAYS <= 3650:
    raise RuntimeError("GMAIL_INITIAL_SYNC_DAYS must be between 1 and 3650.")

if not DEMO_MODE and (
    len(SECRET_KEY) < 32
    or "replace" in SECRET_KEY.lower()
    or "development-only" in SECRET_KEY.lower()
):
    raise RuntimeError("Production mode requires a unique JWT_SECRET of at least 32 characters.")
if READER_BACKEND not in {"deterministic", "ollama"}:
    raise RuntimeError("READER_BACKEND must be either 'deterministic' or 'ollama'.")

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {})
pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
model_router = ModelRouter()
model_router.detector_factory = lambda: get_detector()
model_router.writer_factory = lambda: NvidiaWriter()


async def gmail_sync_scheduler():
    while True:
        await asyncio.sleep(GMAIL_SYNC_INTERVAL_SECONDS)
        try:
            if not gmail_connection_status(engine)["connected"]:
                continue
            await asyncio.to_thread(
                sync_gmail,
                engine,
                UPLOAD_DIR,
                os.getenv("MAIL_TOKEN_ENCRYPTION_KEY", ""),
                GMAIL_INITIAL_SYNC_DAYS,
            )
        except MailboxError as exc:
            logging.getLogger(__name__).warning(
                "Scheduled Gmail sync failed: %s", exc.detail
            )
        except SQLAlchemyError:
            logging.getLogger(__name__).warning(
                "Scheduled Gmail sync could not access the mailbox database"
            )


async def monitoring_retention_scheduler():
    while True:
        try:
            await asyncio.to_thread(purge_monitoring_history)
        except SQLAlchemyError:
            logging.getLogger(__name__).warning(
                "Monitoring history retention cleanup could not access the database"
            )
        await asyncio.sleep(24 * 60 * 60)


@asynccontextmanager
async def lifespan(app: FastAPI):
    sync_task = asyncio.create_task(gmail_sync_scheduler())
    retention_task = asyncio.create_task(monitoring_retention_scheduler())
    try:
        yield
    finally:
        for task in (sync_task, retention_task):
            task.cancel()
        for task in (sync_task, retention_task):
            try:
                await task
            except asyncio.CancelledError:
                pass


app = FastAPI(title="RecruitTrack AI Security", lifespan=lifespan)
allowed_origins = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ALLOWED_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    ).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["accept", "accept-encoding", "authorization", "content-type", "dnt", "origin", "user-agent", "x-csrftoken", "x-requested-with"],
)

MAX_REQUEST_BODY_BYTES = 1024 * 1024  # 1 MB for JSON API requests


@app.middleware("http")
async def limit_request_body(request: Request, call_next):
    upload_path = re.fullmatch(r"/api/applications/[^/]+/documents", request.url.path)
    if request.method in {"POST", "PUT", "PATCH"} and not upload_path:
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                length = int(content_length)
            except ValueError:
                return JSONResponse({"detail": "Invalid content length"}, status_code=400)
            if length > MAX_REQUEST_BODY_BYTES:
                return JSONResponse({"detail": "Request body too large"}, status_code=413)
    return await call_next(request)


PUBLIC_API_PATHS = {
    "/api/health",
    "/api/auth/login",
    "/api/auth/bootstrap",
    "/api/auth/bootstrap/status",
    "/api/auth/google/start",
    "/api/auth/google/callback",
    "/api/auth/google/exchange",
}
AUDITOR_WRITE_PATHS = {
    "/api/monitoring/events",
    "/api/monitoring/issues",
}


@app.middleware("http")
async def authenticate_api_request(request: Request, call_next):
    path = request.url.path
    if request.method == "OPTIONS":
        return await call_next(request)
    public_path = (
        path in PUBLIC_API_PATHS
        or (path.startswith("/api/oauth/") and path.endswith("/callback"))
        or path.startswith("/api/webhooks/")
    )
    if path.startswith("/api/") and not public_path:
        authorization = request.headers.get("authorization", "")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return JSONResponse({"detail": "Authentication required"}, status_code=401)
        try:
            claims = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
            email = claims.get("sub")
            org_id = claims.get("org_id")
            jti = claims.get("jti")
            if not email or not jti:
                raise JWTError("Token subject is missing")
        except JWTError:
            return JSONResponse({"detail": "Invalid or expired access token"}, status_code=401)
        with engine.connect() as conn:
            if org_id:
                user = conn.execute(text("SELECT * FROM users WHERE email=:email AND organization_id=:org_id"), {
                    "email": email, "org_id": org_id,
                }).mappings().first()
            else:
                user = conn.execute(text("SELECT * FROM users WHERE email=:email"), {
                    "email": email,
                }).mappings().first()
        if not user:
            return JSONResponse({"detail": "User account is no longer active"}, status_code=401)
        with engine.connect() as conn:
            session = conn.execute(text("""SELECT jti FROM auth_sessions
                WHERE jti=:jti AND user_id=:user_id AND revoked_at IS NULL
                  AND expires_at > :now"""), {
                    "jti": jti, "user_id": user["id"], "now": utcnow(),
            }).first()
        if not session:
            return JSONResponse({"detail": "Access token has been revoked"}, status_code=401)
        user_dict = dict(user)
        if org_id and not user_dict.get("organization_id"):
            user_dict["organization_id"] = org_id
        request.state.user = user_dict
        request.state.jti = jti
        if (
            request.method in {"POST", "PUT", "PATCH", "DELETE"}
            and user["role"] == "auditor"
            and path not in AUDITOR_WRITE_PATHS
        ):
            return JSONResponse({"detail": "Auditor accounts are read-only"}, status_code=403)
        request.state.user = dict(user)
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self';",
    )
    if path.startswith("/api/auth/"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    return response


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def encrypt_file_content(content: bytes) -> bytes:
    key = os.getenv("FILE_ENCRYPTION_KEY") or os.getenv("MAIL_TOKEN_ENCRYPTION_KEY", "")
    if not key:
        raise RuntimeError("FILE_ENCRYPTION_KEY is not configured")
    try:
        return Fernet(key.encode()).encrypt(content)
    except (TypeError, ValueError) as exc:
        raise RuntimeError("FILE_ENCRYPTION_KEY is invalid") from exc


def decrypt_file_content(content: bytes) -> bytes:
    key = os.getenv("FILE_ENCRYPTION_KEY") or os.getenv("MAIL_TOKEN_ENCRYPTION_KEY", "")
    if not key:
        raise RuntimeError("FILE_ENCRYPTION_KEY is not configured")
    try:
        return Fernet(key.encode()).decrypt(content)
    except (InvalidToken, TypeError, ValueError) as exc:
        raise RuntimeError("Stored file cannot be decrypted") from exc


def purge_monitoring_history():
    cutoff = (
        datetime.now(timezone.utc) - timedelta(days=MONITORING_RETENTION_DAYS)
    ).isoformat()
    with engine.begin() as conn:
        conn.execute(
            text("DELETE FROM monitoring_events WHERE created_at < :cutoff"),
            {"cutoff": cutoff},
        )
        conn.execute(
            text("DELETE FROM monitoring_issues WHERE created_at < :cutoff"),
            {"cutoff": cutoff},
        )


def init_db():
    statements = [
        """CREATE TABLE IF NOT EXISTS oauth_states (
            id TEXT PRIMARY KEY, provider TEXT, state TEXT UNIQUE,
            redirect_uri TEXT, organization_id TEXT, actor_id TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS auth_login_codes (
            code_hash TEXT PRIMARY KEY, email TEXT, expires_at TEXT,
            created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS auth_sessions (
            jti TEXT PRIMARY KEY, user_id TEXT, organization_id TEXT,
            expires_at TEXT, revoked_at TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS mailbox_messages (
            id TEXT PRIMARY KEY, provider TEXT, message_id TEXT,
            status TEXT, payload_hash TEXT, received_at TEXT,
            UNIQUE(provider, message_id))""",
        """CREATE TABLE IF NOT EXISTS mailbox_credentials (
            provider TEXT PRIMARY KEY, email TEXT, encrypted_tokens TEXT,
            updated_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS mailbox_sync_state (
            provider TEXT PRIMARY KEY, last_sync_at TEXT, last_attempt_at TEXT,
            last_error TEXT, messages_scanned INTEGER, attachments_queued INTEGER,
            attachments_skipped INTEGER)""",
        """CREATE TABLE IF NOT EXISTS mailbox_email_scan_state (
            provider TEXT PRIMARY KEY, last_scan_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS mailbox_message_scans (
            provider_message_id TEXT PRIMARY KEY, scanned_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS job_application_emails (
            id TEXT PRIMARY KEY, provider_message_id TEXT UNIQUE, sender TEXT,
            subject TEXT, snippet TEXT, received_at TEXT, suggested_job_id TEXT,
            match_reason TEXT, status TEXT, application_id TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS resume_review_queue (
            id TEXT PRIMARY KEY, provider_message_id TEXT, attachment_id TEXT,
            sender TEXT, subject TEXT, filename TEXT, content_type TEXT,
            storage_key TEXT, sha256 TEXT, received_at TEXT, status TEXT,
            application_id TEXT, document_id TEXT, created_at TEXT,
            UNIQUE(provider_message_id, attachment_id))""",
        """CREATE TABLE IF NOT EXISTS email_drafts (
            id TEXT PRIMARY KEY, application_id TEXT, template_id TEXT,
            recipient TEXT, subject TEXT, body TEXT, content_hash TEXT,
            status TEXT, approver_id TEXT, provider_message_id TEXT,
            creator_id TEXT, organization_id TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS processing_jobs (
            id TEXT PRIMARY KEY, job_type TEXT, resource_id TEXT,
            status TEXT, queue_depth INTEGER, error TEXT, started_at TEXT,
            completed_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS agent_checkpoints (
            run_id TEXT PRIMARY KEY, state TEXT, completed_tools TEXT,
            input_hash TEXT, output_hash TEXT, retry_count INTEGER,
            model_versions TEXT, prompt_versions TEXT, approval_state TEXT,
            created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS agent_trace (
            id TEXT PRIMARY KEY, run_id TEXT, step TEXT, tool_name TEXT,
            model_name TEXT, status TEXT, input_hash TEXT, output_hash TEXT,
            latency_ms INTEGER, metadata TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY, email TEXT UNIQUE, password_hash TEXT,
            display_name TEXT, role TEXT, organization_id TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS workspace_state (
            id INTEGER PRIMARY KEY, initialized_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS jobs (
            id TEXT PRIMARY KEY, title TEXT, department TEXT, location TEXT,
            description TEXT, required_skills TEXT, preferred_skills TEXT,
            screening_rubric TEXT, status TEXT, organization_id TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS applicants (
            id TEXT PRIMARY KEY, name TEXT, email TEXT, phone TEXT,
            status TEXT, organization_id TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS applications (
            id TEXT PRIMARY KEY, applicant_id TEXT, job_id TEXT,
            status TEXT, extracted_profile TEXT, organization_id TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS documents (
            id TEXT PRIMARY KEY, application_id TEXT, storage_key TEXT,
            filename TEXT, sha256 TEXT, page_count INTEGER,
            status TEXT, organization_id TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS security_findings (
            id TEXT PRIMARY KEY, document_id TEXT, label TEXT, score REAL,
            evidence TEXT, page_no INTEGER, chunk_no INTEGER, source_kind TEXT,
            source_excerpt TEXT, start_char INTEGER, end_char INTEGER,
            organization_id TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS reader_results (
            id TEXT PRIMARY KEY, document_id TEXT, payload TEXT,
            validation_status TEXT, organization_id TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS action_proposals (
            id TEXT PRIMARY KEY, document_id TEXT, application_id TEXT,
            action_type TEXT, payload TEXT, action_hash TEXT,
            policy_status TEXT, expires_at TEXT, status TEXT, organization_id TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS approvals (
            id TEXT PRIMARY KEY, proposal_id TEXT, approver_id TEXT,
            decision TEXT, action_hash TEXT, decided_at TEXT, organization_id TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS audit_events (
            id TEXT PRIMARY KEY, actor_id TEXT, event_type TEXT,
            resource_type TEXT, resource_id TEXT, metadata TEXT, organization_id TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS monitoring_events (
            id TEXT PRIMARY KEY, session_id TEXT NOT NULL, actor_id TEXT NOT NULL,
            event_type TEXT NOT NULL, route TEXT, summary TEXT, created_at TEXT NOT NULL)""",
        """CREATE TABLE IF NOT EXISTS monitoring_issues (
            id TEXT PRIMARY KEY, session_id TEXT, reporter_id TEXT NOT NULL,
            title TEXT NOT NULL, description TEXT NOT NULL, route TEXT,
            status TEXT NOT NULL, created_at TEXT NOT NULL)""",
        """CREATE INDEX IF NOT EXISTS idx_monitoring_events_created_at
            ON monitoring_events(created_at)""",
        """CREATE INDEX IF NOT EXISTS idx_monitoring_events_session_id
            ON monitoring_events(session_id)""",
        """CREATE INDEX IF NOT EXISTS idx_monitoring_issues_created_at
            ON monitoring_issues(created_at)""",
        """CREATE TRIGGER IF NOT EXISTS audit_events_append_only_update
            BEFORE UPDATE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'audit events are append-only');
            END""",
        """CREATE TRIGGER IF NOT EXISTS audit_events_append_only_delete
            BEFORE DELETE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'audit events are append-only');
            END""",
    ]
    with engine.begin() as conn:
        for statement in statements:
            conn.execute(text(statement))
    # Backward compatibility: add organization_id to existing tables
    alter_statements = [
        "ALTER TABLE oauth_states ADD COLUMN organization_id TEXT",
        "ALTER TABLE oauth_states ADD COLUMN actor_id TEXT",
        "ALTER TABLE users ADD COLUMN organization_id TEXT",
        "ALTER TABLE jobs ADD COLUMN organization_id TEXT",
        "ALTER TABLE applicants ADD COLUMN organization_id TEXT",
        "ALTER TABLE applications ADD COLUMN organization_id TEXT",
        "ALTER TABLE applications ADD COLUMN extracted_profile TEXT",
        "ALTER TABLE documents ADD COLUMN organization_id TEXT",
        "ALTER TABLE security_findings ADD COLUMN organization_id TEXT",
        "ALTER TABLE security_findings ADD COLUMN chunk_no INTEGER",
        "ALTER TABLE security_findings ADD COLUMN source_kind TEXT",
        "ALTER TABLE security_findings ADD COLUMN source_excerpt TEXT",
        "ALTER TABLE security_findings ADD COLUMN start_char INTEGER",
        "ALTER TABLE security_findings ADD COLUMN end_char INTEGER",
        "ALTER TABLE reader_results ADD COLUMN organization_id TEXT",
        "ALTER TABLE action_proposals ADD COLUMN organization_id TEXT",
        "ALTER TABLE approvals ADD COLUMN organization_id TEXT",
        "ALTER TABLE audit_events ADD COLUMN organization_id TEXT",
        "ALTER TABLE email_drafts ADD COLUMN creator_id TEXT",
        "ALTER TABLE email_drafts ADD COLUMN organization_id TEXT",
    ]
    for stmt in alter_statements:
        try:
            with engine.begin() as conn:
                conn.execute(text(stmt))
        except SQLAlchemyError:
            # Column already exists; ignore
            pass
    with engine.begin() as conn:
        count = conn.execute(text("SELECT COUNT(*) FROM users")).scalar()
        if not count:
            if DEMO_MODE:
                conn.execute(text("""INSERT INTO users
                    (id,email,password_hash,display_name,role,organization_id,created_at)
                    VALUES (:id,'admin@recruittrack.local',:password,
                    'HR Administrator','admin',:org_id,:now)"""), {
                    "id": "user-1", "password": pwd_context.hash("admin123"),
                    "org_id": "org-demo-1", "now": utcnow(),
                })
            else:
                email = os.getenv("BOOTSTRAP_ADMIN_EMAIL", "").strip()
                password = os.getenv("BOOTSTRAP_ADMIN_PASSWORD", "")
                display_name = os.getenv("BOOTSTRAP_ADMIN_NAME", "Workspace Administrator")
                google_oauth_enabled = bool(
                    os.getenv("GOOGLE_CLIENT_ID") and os.getenv("GOOGLE_CLIENT_SECRET")
                )
                org_id = os.getenv("BOOTSTRAP_ORGANIZATION_ID", "org-1")
                if (email or password) and not google_oauth_enabled:
                    if not email or len(password) < 16:
                        raise RuntimeError(
                            "Bootstrap email and a password of at least 16 characters are required."
                        )
                    conn.execute(text("""INSERT INTO users
                        (id,email,password_hash,display_name,role,organization_id,created_at)
                        VALUES (:id,:email,:password,:display_name,'admin',:org_id,:now)"""), {
                        "id": str(uuid.uuid4()), "email": email,
                        "password": pwd_context.hash(password),
                        "display_name": display_name,
                        "org_id": org_id, "now": utcnow(),
                    })
        job_count = conn.execute(text("SELECT COUNT(*) FROM jobs")).scalar()
        if DEMO_MODE and not job_count:
            conn.execute(text("""INSERT INTO jobs
                (id,title,department,location,description,required_skills,preferred_skills,screening_rubric,status,organization_id,created_at)
                VALUES (:id,:title,'Engineering','Remote','Build secure AI systems',
                :required,:preferred,:rubric,'active',:org_id,:now)"""), {
                    "id": "demo-job-1", "title": "AI Security Engineer",
                    "required": json.dumps(["Python", "FastAPI", "Security"]),
                    "preferred": json.dumps(["React", "Docker"]),
                    "rubric": json.dumps({"technical": 60, "experience": 25, "education": 15}),
                    "org_id": "org-demo-1",
                    "now": utcnow(),
            })


init_db()


class LoginRequest(BaseModel):
    email: str
    password: str


class MonitoringEventRequest(BaseModel):
    session_id: UUID
    event_type: Literal[
        "session_started", "session_ended", "page_view",
        "user_action", "api_error", "client_error",
    ]
    route: str | None = Field(default=None, max_length=300)
    summary: str | None = Field(default=None, max_length=500)


class MonitoringIssueRequest(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    description: str = Field(min_length=1, max_length=5000)
    route: str | None = Field(default=None, max_length=300)
    session_id: UUID | None = None

    @field_validator("title", "description")
    @classmethod
    def require_nonblank_text(cls, value):
        if not value.strip():
            raise ValueError("This field cannot be blank")
        return value.strip()


class BootstrapRequest(BaseModel):
    email: str = Field(min_length=5, max_length=320)
    password: str = Field(min_length=16, max_length=256)
    display_name: str = Field(default="Workspace Administrator", min_length=1, max_length=120)
    bootstrap_token: str = Field(min_length=16, max_length=256)


class JobRequest(BaseModel):
    title: str
    department: str = "Engineering"
    location: str = "Remote"
    description: str = ""
    required_skills: list[str] = Field(default_factory=list)
    preferred_skills: list[str] = Field(default_factory=list)
    screening_rubric: dict = Field(default_factory=dict)

    @field_validator("screening_rubric")
    @classmethod
    def validate_screening_rubric(cls, rubric):
        schema_version = rubric.get("schema_version", 1)
        if type(schema_version) is not int or schema_version != 1:
            raise ValueError("Only rubric schema version 1 is supported")
        criteria = rubric.get("criteria", [])
        if not isinstance(criteria, list) or len(criteria) > 100:
            raise ValueError("Rubric criteria must be a list with at most 100 items")
        allowed_categories = {
            "skill", "experience", "education", "certification", "indicator",
        }
        names = set()
        for criterion in criteria:
            if not isinstance(criterion, dict):
                raise ValueError("Each rubric criterion must be an object")
            name = criterion.get("name")
            category = criterion.get("category", "skill")
            weight = criterion.get("weight", 1)
            terms = criterion.get("terms", [name] if isinstance(name, str) else [])
            required = criterion.get("required", True)
            if not isinstance(name, str) or not name.strip() or len(name) > 120:
                raise ValueError("Each rubric criterion needs a name of at most 120 characters")
            if name.casefold() in names:
                raise ValueError("Rubric criterion names must be unique")
            names.add(name.casefold())
            if category not in allowed_categories:
                raise ValueError("Rubric criterion category is not supported")
            if not isinstance(weight, (int, float)) or not math.isfinite(weight) or not 0 <= weight <= 100:
                raise ValueError("Rubric weights must be finite numbers between 0 and 100")
            if not isinstance(terms, list) or not terms or any(
                not isinstance(term, str) or not term.strip() or len(term) > 120
                for term in terms
            ):
                raise ValueError("Rubric terms must be a non-empty list of short strings")
            if len(terms) > 20 or not isinstance(required, bool):
                raise ValueError("Rubric terms or required flag are invalid")
        return {**rubric, "schema_version": schema_version}


class ApplicantRequest(BaseModel):
    name: str
    email: str
    phone: str = ""
    job_id: str


class MailboxAssignmentRequest(BaseModel):
    application_id: str = Field(min_length=1, max_length=128)


class JobApplicationEmailConfirmRequest(BaseModel):
    job_id: str | None = Field(default=None, min_length=1, max_length=128)


class ReaderPayload(BaseModel):
    candidate_name: str | None = None
    skills: list[str] = Field(default_factory=list, max_length=100)
    experience_years: float | None = Field(default=None, ge=0, le=60)
    education: list[str] = Field(default_factory=list, max_length=20)
    evidence: list[dict] = Field(default_factory=list, max_length=200)
    missing_evidence: list[str] = Field(default_factory=list, max_length=100)


def build_ats_result(job: dict, reader: dict, security_status: str) -> dict:
    """Compare extracted evidence with a recruiter-authored rubric deterministically."""
    rubric = json.loads(job.get("screening_rubric") or "{}")
    criteria = rubric.get("criteria", []) if isinstance(rubric, dict) else []
    rubric_schema_version = rubric.get("schema_version", 1) if isinstance(rubric, dict) else 1
    if not criteria:
        required = json.loads(job.get("required_skills") or "[]")
        preferred = json.loads(job.get("preferred_skills") or "[]")
        criteria = [
            {"name": str(term), "category": "skill", "required": True, "weight": 1, "terms": [str(term)]}
            for term in required
        ] + [
            {"name": str(term), "category": "skill", "required": False, "weight": 1, "terms": [str(term)]}
            for term in preferred
        ]
    evidence = reader.get("evidence", [])
    results = []
    canonical_criteria = []
    total_weight = matched_weight = 0.0
    for criterion in criteria:
        name = criterion["name"].strip()
        category = criterion.get("category", "skill")
        terms = criterion.get("terms") or [name]
        required = criterion.get("required", True)
        weight = float(criterion.get("weight", 1))
        total_weight += weight
        canonical_criteria.append({
            "name": name,
            "category": category,
            "required": required,
            "weight": weight,
            "terms": terms,
        })
        found = next((
            item for item in evidence
            if isinstance(item, dict)
            and isinstance(item.get("text"), str)
            and (
                item.get("type") in (None, category)
                or (category == "indicator" and item.get("type") == "job-specific")
            )
            and any(term.casefold() in item["text"].casefold() for term in terms)
        ), None)
        state = "matched" if found else "not_found"
        if found:
            matched_weight += weight
        results.append({
            "criterion": name,
            "category": category,
            "required": bool(required),
            "weight": weight,
            "state": state,
            "source": found,
        })
    required_results = [item for item in results if item["required"]]
    preferred_results = [item for item in results if not item["required"]]
    required_matches = [item for item in required_results if item["state"] == "matched"]
    required_missing = [item["criterion"] for item in required_results if item["state"] != "matched"]
    preferred_matches = [item for item in preferred_results if item["state"] == "matched"]
    preferred_missing = [item["criterion"] for item in preferred_results if item["state"] != "matched"]
    category_results = {}
    for item in results:
        category_results.setdefault(item["category"], []).append(item)
    score = round(100 * matched_weight / total_weight) if total_weight else None
    rubric_hash = hashlib.sha256(json.dumps(
        {"schema_version": rubric_schema_version, "criteria": canonical_criteria},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")).hexdigest()
    uncertainty = []
    if not evidence:
        uncertainty.append("No extractable text evidence was available.")
    if security_status != "SAFE":
        uncertainty.append("Security review is pending; independently verify source evidence.")
    return {
        "engine_version": "rubric-evidence-v2",
        "rubric_schema_version": rubric_schema_version,
        "rubric_hash": rubric_hash,
        "score": score,
        "score_label": "evidence coverage" if score is not None else "not scored",
        "coverage": {
            "matched_weight": matched_weight,
            "total_weight": total_weight,
            "unmatched_weight": total_weight - matched_weight,
            "formula": "matched criterion weight / total criterion weight; not-found criteria count as zero",
        },
        "criteria": results,
        "categories": category_results,
        "required": {"matched": required_matches, "missing": required_missing},
        "preferred": {"matched": preferred_matches, "missing": preferred_missing},
        "contradictions": [],
        "uncertainty": uncertainty,
        "security_status": security_status,
        "human_review_required": True,
        "decision": None,
    }


def validate_reader_evidence(reader: dict, segments: list[tuple]) -> None:
    evidence_by_page = {}
    for page_no, segment_text, *_ in segments:
        evidence_by_page.setdefault(page_no, []).append(segment_text)

    for item in reader.get("evidence", []):
        if not isinstance(item, dict):
            raise ValueError("Reader evidence entries must be objects")
        page_no = item.get("page")
        source_text = item.get("text")
        if (
            not isinstance(page_no, int)
            or isinstance(page_no, bool)
            or not isinstance(source_text, str)
            or not source_text.strip()
            or len(source_text) > 1200
        ):
            raise ValueError("Reader evidence must include a valid page and bounded source quote")
        if not any(source_text in page_text for page_text in evidence_by_page.get(page_no, [])):
            raise ValueError(f"Reader evidence quote does not match source page {page_no}")
        value = item.get("value")
        if value is not None and (
            not isinstance(value, str) or value.casefold() not in source_text.casefold()
        ):
            raise ValueError("Reader evidence value is not present in its cited source quote")


def skill_claimed(segment: str, skill: str, start: int) -> bool:
    prefix = segment[max(0, start - 45):start].casefold()
    if re.search(r"\b(?:never|not|no)\s+(?:used?|have|had|worked\s+with|experience\s+with)\s*$", prefix):
        return False
    if re.search(r"\b(?:never|not)\s+(?:used?|have|had)\s*$", prefix):
        return False
    return True


def create_token(email: str, org_id: str | None = None):
    jti = str(uuid.uuid4())
    expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
    claims = {"sub": email, "jti": jti, "exp": expires_at}
    if org_id:
        claims["org_id"] = org_id
    with engine.begin() as conn:
        user = conn.execute(text("""SELECT id,organization_id FROM users
            WHERE email=:email AND (:org IS NULL OR organization_id=:org)"""), {
                "email": email, "org": org_id,
        }).mappings().first()
        if not user:
            raise RuntimeError("Cannot issue a token for an unknown user")
        conn.execute(text("""INSERT INTO auth_sessions
            (jti,user_id,organization_id,expires_at,revoked_at,created_at)
            VALUES (:jti,:user,:org,:expires,NULL,:now)"""), {
                "jti": jti, "user": user["id"],
                "org": user["organization_id"], "expires": expires_at.isoformat(),
                "now": utcnow(),
        })
    return jwt.encode(claims, SECRET_KEY, algorithm="HS256")


def current_user(request: Request | None = None):
    if request is not None:
        user = getattr(request.state, "user", None)
        if not user:
            raise HTTPException(401, "Authentication required")
        return user
    # Public provider callbacks and webhooks are system actors, not browser users.
    return {"id": "system", "role": "system"}


def require_role(request: Request, *roles: str):
    user = current_user(request)
    if user["role"] not in roles:
        raise HTTPException(403, f"Required role: {' or '.join(roles)}")
    return user


def audit(actor_id: str, event_type: str, resource_type: str, resource_id: str, metadata: dict):
    with engine.begin() as conn:
        organization_id = conn.execute(text(
            "SELECT organization_id FROM users WHERE id=:actor"
        ), {"actor": actor_id}).scalar()
        conn.execute(text("""INSERT INTO audit_events
            (id, actor_id, event_type, resource_type, resource_id, metadata,
             organization_id, created_at)
            VALUES (:id,:actor,:type,:rtype,:rid,:meta,:org,:now)"""), {
                "id": str(uuid.uuid4()), "actor": actor_id, "type": event_type,
                "rtype": resource_type, "rid": resource_id,
                "meta": json.dumps(metadata), "org": organization_id,
                "now": utcnow(),
        })


def sanitize_monitoring_text(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    sanitized = re.sub(r"(?i)\b(Bearer|Basic)\s+\S+", r"\1 [redacted]", value)
    sanitized = re.sub(
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
        "[redacted token]",
        sanitized,
    )
    sanitized = re.sub(
        r"\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}"
        r"|AKIA[0-9A-Z]{16}|ya29\.[0-9A-Za-z._-]{16,})\b",
        "[redacted token]",
        sanitized,
    )
    sanitized = re.sub(
        r"://[^/\s:@]+:[^/\s@]+@",
        "://[redacted]@",
        sanitized,
    )
    sanitized = re.sub(
        r"(?i)\b(api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token"
        r"|webhook[_-]?secret|bootstrap[_-]?token|authorization|cookie|secret|token|password)"
        r"\b\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)",
        r"\1=[redacted]",
        sanitized,
    )
    sanitized = re.sub(
        r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b",
        "[email]",
        sanitized,
    )
    sanitized = "".join(
        character for character in sanitized
        if character.isprintable() or character in "\n\t"
    )
    return sanitized.strip()[:limit]


def sanitize_monitoring_route(route: str | None) -> str | None:
    if route is None:
        return None
    safe_route = unquote(route.split("?", 1)[0].split("#", 1)[0]).strip()
    if not safe_route.startswith("/") or safe_route.startswith("//") or "://" in safe_route:
        return "/"
    safe_route = re.sub(
        r"(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        ":id",
        safe_route,
    )
    safe_route = re.sub(r"/\d+(?=/|$)", "/:id", safe_route)
    safe_route = re.sub(
        r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b",
        ":email",
        safe_route,
    )
    return safe_route[:250]


def enforce_monitoring_rate_limit(actor_id: str, bucket_name: str, limit: int):
    now = time.monotonic()
    cutoff = now - MONITORING_RATE_WINDOW_SECONDS
    key = (bucket_name, actor_id)
    with _monitoring_rate_lock:
        timestamps = _monitoring_rate_buckets[key]
        while timestamps and timestamps[0] < cutoff:
            timestamps.popleft()
        if len(timestamps) >= limit:
            raise HTTPException(429, "Too many monitoring submissions; please try again shortly.")
        timestamps.append(now)


def lock_workspace_setup(conn):
    conn.execute(text("""INSERT INTO workspace_state (id,initialized_at)
        VALUES (1,:now) ON CONFLICT (id) DO NOTHING"""), {"now": utcnow()})
    conn.execute(text(
        "UPDATE workspace_state SET initialized_at=initialized_at WHERE id=1"
    ))


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.post("/api/oauth/{provider}/start")
def oauth_start(provider: str, request: Request):
    user = require_role(request, "admin")
    if provider not in {"gmail", "microsoft"}:
        raise HTTPException(404, "Unknown mailbox provider")
    state = secrets.token_urlsafe(32)
    redirect_uri = os.getenv(
        f"{provider.upper()}_REDIRECT_URI",
        str(request.url_for("oauth_callback", provider=provider)),
    )
    with engine.begin() as conn:
        conn.execute(text("""INSERT INTO oauth_states
            (id,provider,state,redirect_uri,organization_id,actor_id,created_at)
            VALUES (:id,:provider,:state,:redirect,:org,:actor,:now)"""), {
                "id": str(uuid.uuid4()), "provider": provider, "state": state,
                "redirect": redirect_uri, "org": user["organization_id"],
                "actor": user["id"], "now": utcnow(),
        })
    try:
        url = gmail_authorize_url(state, redirect_uri) if provider == "gmail" \
            else microsoft_authorize_url(state, redirect_uri)
    except RuntimeError as exc:
        raise HTTPException(503, str(exc)) from exc
    response = JSONResponse({"authorization_url": url, "state": state, "redirect_uri": redirect_uri})
    response.set_cookie(
        f"mailbox_oauth_state_{provider}",
        state,
        max_age=600,
        path=f"/api/oauth/{provider}/callback",
        secure=redirect_uri.lower().startswith("https://"),
        httponly=True,
        samesite="lax",
    )
    return response


@app.get("/api/oauth/{provider}/callback", name="oauth_callback")
def oauth_callback(provider: str, request: Request, code: str, state: str):
    if provider not in {"gmail", "microsoft"}:
        raise HTTPException(404, "Unknown mailbox provider")
    state_cookie = request.cookies.get(f"mailbox_oauth_state_{provider}", "")
    if not state or not state_cookie or not hmac.compare_digest(state, state_cookie):
        raise HTTPException(400, "Invalid or missing OAuth state cookie")
    with engine.begin() as conn:
        row = conn.execute(text("""SELECT * FROM oauth_states
            WHERE provider=:provider AND state=:state"""), {
                "provider": provider, "state": state,
            }).mappings().first()
        if not row:
            raise HTTPException(400, "Invalid or replayed OAuth state")
        conn.execute(text("DELETE FROM oauth_states WHERE state=:state"), {"state": state})
    if datetime.fromisoformat(row["created_at"]) < datetime.now(timezone.utc) - timedelta(minutes=10):
            raise HTTPException(400, "OAuth state expired; restart authorization")
    try:
        tokens = exchange_gmail_code(code, row["redirect_uri"]) if provider == "gmail" \
            else exchange_microsoft_code(code, row["redirect_uri"])
    except httpx.HTTPStatusError as exc:
        raise HTTPException(502, f"OAuth provider rejected the authorization code (HTTP {exc.response.status_code})") from exc
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(502, "OAuth provider authorization failed") from exc
    if not isinstance(tokens, dict):
        raise HTTPException(502, "OAuth provider returned an invalid token response")

    mailbox_email = None
    if provider == "gmail":
        encryption_key = os.getenv("MAIL_TOKEN_ENCRYPTION_KEY", "")
        try:
            existing = load_gmail_account(engine, encryption_key)
            if not tokens.get("refresh_token") and existing:
                tokens["refresh_token"] = existing["tokens"].get("refresh_token")
            access_token = tokens.get("access_token")
            if not isinstance(access_token, str) or not access_token:
                raise MailboxError(502, "Google did not return an access token")
            profile = gmail_user_profile(access_token)
            if not isinstance(profile, dict) or not isinstance(profile.get("email"), str) \
                    or not profile["email"].strip() or len(profile["email"]) > 320:
                raise MailboxError(502, "Google did not return a mailbox email address")
            if profile.get("email_verified") is not True:
                raise MailboxError(403, "The connected Google account email is not verified")
            mailbox_email = profile["email"]
            save_gmail_account(engine, encryption_key, tokens, mailbox_email)
        except MailboxError as exc:
            raise HTTPException(exc.status_code, exc.detail) from exc
        except httpx.HTTPStatusError as exc:
            raise HTTPException(502, f"Gmail account lookup failed (HTTP {exc.response.status_code})") from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise HTTPException(502, "Gmail account lookup failed") from exc

    audit(f"system:{provider}", "mailbox.oauth.authorized", "mailbox", provider,
          {"provider": provider, "token_type": tokens.get("token_type"), "expires_in": tokens.get("expires_in")})
    response = RedirectResponse(
        f"{FRONTEND_URL}/app/email-security",
        status_code=303,
    )
    response.delete_cookie(
        f"mailbox_oauth_state_{provider}",
        path=f"/api/oauth/{provider}/callback",
        secure=row["redirect_uri"].lower().startswith("https://"),
        httponly=True,
        samesite="lax",
    )
    return response


@app.get("/api/mailbox/status")
def mailbox_status(request: Request):
    current_user(request)
    return {
        **gmail_connection_status(engine),
        "initial_sync_days": GMAIL_INITIAL_SYNC_DAYS,
        "sync_interval_seconds": GMAIL_SYNC_INTERVAL_SECONDS,
    }


@app.post("/api/mailbox/gmail/sync")
def gmail_sync_now(request: Request):
    user = current_user(request)
    try:
        result = sync_gmail(
            engine,
            UPLOAD_DIR,
            os.getenv("MAIL_TOKEN_ENCRYPTION_KEY", ""),
            GMAIL_INITIAL_SYNC_DAYS,
        )
    except MailboxError as exc:
        raise HTTPException(exc.status_code, exc.detail) from exc
    audit(user["id"], "mailbox.gmail.synced", "mailbox", "gmail", result)
    return result


@app.get("/api/job-application-emails")
def list_job_application_emails(request: Request):
    current_user(request)
    with engine.connect() as conn:
        rows = conn.execute(text("""SELECT e.id,e.sender,e.subject,e.snippet,
            e.received_at,e.suggested_job_id,e.match_reason,e.status,
            j.title AS suggested_job_title
            FROM job_application_emails e
            LEFT JOIN jobs j ON j.id=e.suggested_job_id
            WHERE e.status IN ('suggested','unmatched')
            ORDER BY e.received_at DESC LIMIT 200""")).mappings().all()
    return [dict(row) for row in rows]


@app.post("/api/job-application-emails/{email_id}/confirm")
def confirm_job_application_email(
    email_id: str,
    payload: JobApplicationEmailConfirmRequest,
    request: Request,
):
    user = current_user(request)
    with engine.begin() as conn:
        email_row = conn.execute(text("""SELECT * FROM job_application_emails
            WHERE id=:id"""), {"id": email_id}).mappings().first()
        if not email_row:
            raise HTTPException(404, "Application email not found")
        if email_row["status"] == "confirmed":
            return {
                "status": "confirmed",
                "application_id": email_row["application_id"],
                "already_confirmed": True,
            }
        if email_row["status"] not in {"suggested", "unmatched"}:
            raise HTTPException(409, "Application email is no longer awaiting review")

        job_id = payload.job_id or email_row["suggested_job_id"]
        if not job_id:
            raise HTTPException(422, "Choose a job role before confirming this email")
        job = conn.execute(text("SELECT id FROM jobs WHERE id=:id"), {
            "id": job_id,
        }).first()
        if not job:
            raise HTTPException(404, "Job not found")

        created = create_applicant_application(
            conn,
            email_row["sender"] or "",
            job_id,
            user["organization_id"],
        )
        if not created:
            raise HTTPException(422, "The email sender does not contain a valid address")
        applicant_id = created["applicant_id"]
        application_id = created["application_id"]
        updated = conn.execute(text("""UPDATE job_application_emails
            SET suggested_job_id=:job,status='confirmed',application_id=:application
            WHERE id=:id AND status IN ('suggested','unmatched')"""), {
                "job": job_id,
                "application": application_id,
                "id": email_id,
        })
        if updated.rowcount != 1:
            raise HTTPException(409, "Application email was reviewed concurrently")
        conn.execute(text("""UPDATE resume_review_queue
            SET application_id=:application
            WHERE provider_message_id=:message
              AND status='pending_review'"""), {
                "application": application_id,
                "message": email_row["provider_message_id"],
        })

    audit(user["id"], "mailbox.application_email.confirmed", "application",
          application_id, {"job_id": job_id, "message_id": email_row["provider_message_id"]})
    return {
        "status": "confirmed",
        "applicant_id": applicant_id,
        "application_id": application_id,
        "already_confirmed": False,
    }


@app.post("/api/job-application-emails/{email_id}/ignore")
def ignore_job_application_email(email_id: str, request: Request):
    user = current_user(request)
    with engine.begin() as conn:
        email_row = conn.execute(text("""SELECT provider_message_id,status
            FROM job_application_emails WHERE id=:id"""), {
                "id": email_id,
        }).mappings().first()
        if not email_row:
            raise HTTPException(404, "Application email not found")
        if email_row["status"] not in {"suggested", "unmatched"}:
            raise HTTPException(409, "Application email is no longer awaiting review")
        updated = conn.execute(text("""UPDATE job_application_emails
            SET status='ignored' WHERE id=:id AND status IN ('suggested','unmatched')"""), {
                "id": email_id,
        })
        if updated.rowcount != 1:
            raise HTTPException(409, "Application email was reviewed concurrently")
    audit(user["id"], "mailbox.application_email.ignored", "mailbox_email",
          email_id, {"message_id": email_row["provider_message_id"]})
    return {"status": "ignored"}


@app.delete("/api/mailbox/gmail")
def gmail_disconnect(request: Request):
    user = require_role(request, "admin")
    try:
        disconnect_gmail(engine, os.getenv("MAIL_TOKEN_ENCRYPTION_KEY", ""))
    except MailboxError as exc:
        raise HTTPException(exc.status_code, exc.detail) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(502, "Google token revocation failed") from exc
    audit(user["id"], "mailbox.gmail.disconnected", "mailbox", "gmail", {})
    return {"connected": False}


@app.get("/api/mailbox/review-queue")
def mailbox_review_queue(request: Request):
    current_user(request)
    with engine.connect() as conn:
        rows = conn.execute(text("""SELECT id,sender,subject,filename,content_type,
            received_at FROM resume_review_queue
            WHERE status='pending_review'
            ORDER BY received_at DESC LIMIT 100""")).mappings().all()
    return [dict(row) for row in rows]


@app.post("/api/mailbox/review-queue/{item_id}/assign")
def assign_mailbox_resume(
    item_id: str,
    payload: MailboxAssignmentRequest,
    request: Request,
):
    user = current_user(request)
    with engine.connect() as conn:
        item = conn.execute(text("""SELECT * FROM resume_review_queue
            WHERE id=:id AND status='pending_review'"""), {
                "id": item_id,
        }).mappings().first()
        application = conn.execute(text("""SELECT id FROM applications
            WHERE id=:id AND organization_id=:org"""), {
            "id": payload.application_id, "org": user["organization_id"],
        }).first()
    if not item:
        raise HTTPException(404, "Resume is no longer awaiting review")
    if not application:
        raise HTTPException(404, "Application not found")

    storage_key = item["storage_key"]
    stored_file = UPLOAD_DIR / storage_key
    if Path(storage_key).name != storage_key or stored_file.resolve().parent != UPLOAD_DIR.resolve() \
            or not stored_file.is_file():
        raise HTTPException(410, "Queued resume file is unavailable")

    document_id = str(uuid.uuid4())
    with engine.begin() as conn:
        updated = conn.execute(text("""UPDATE resume_review_queue
            SET status='assigned',application_id=:application,document_id=:document
            WHERE id=:id AND status='pending_review'"""), {
                "application": payload.application_id,
                "document": document_id,
                "id": item_id,
        })
        if updated.rowcount != 1:
            raise HTTPException(409, "Resume has already been assigned")
        conn.execute(text("""INSERT INTO documents
            (id,application_id,storage_key,filename,sha256,page_count,status,organization_id,created_at)
            VALUES (:id,:application,:key,:filename,:sha,0,'uploaded',:org,:now)"""), {
                "id": document_id,
                "application": payload.application_id,
                "key": storage_key,
                "filename": item["filename"],
                "sha": item["sha256"],
                "org": user["organization_id"],
                "now": utcnow(),
        })
        conn.execute(text("""UPDATE mailbox_messages SET status='processed'
            WHERE provider='gmail' AND message_id=:message
            AND NOT EXISTS (SELECT 1 FROM resume_review_queue
                WHERE provider_message_id=:message AND status='pending_review')"""), {
                    "message": item["provider_message_id"],
        })
    audit(user["id"], "mailbox.resume.assigned", "document", document_id, {
        "application_id": payload.application_id,
        "filename": item["filename"],
    })
    return {"document_id": document_id, "application_id": payload.application_id}


def google_login_redirect(
    *,
    login_code: str | None = None,
    error: str | None = None,
    secure_cookie: bool = False,
):
    query = {"error": error} if error else {}
    response = RedirectResponse(
        f"{FRONTEND_URL}/auth/google/callback"
        + (f"?{urlencode(query)}" if query else ""),
        status_code=303,
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.delete_cookie(
        "google_oauth_state",
        path="/api/auth/google/callback",
        secure=secure_cookie,
        httponly=True,
        samesite="lax",
    )
    response.delete_cookie(
        "google_login_code",
        path="/api/auth/google/exchange",
        secure=secure_cookie,
        httponly=True,
        samesite="lax",
    )
    if login_code:
        response.set_cookie(
            "google_login_code",
            login_code,
            max_age=120,
            path="/api/auth/google/exchange",
            secure=secure_cookie,
            httponly=True,
            samesite="lax",
        )
    return response


@app.get("/api/auth/google/start")
def google_login_start(request: Request, intent: str = "signin"):
    if intent not in {"signin", "signup"}:
        raise HTTPException(400, "Google auth intent must be signin or signup")
    provider = "google_signup" if intent == "signup" else "google_login"
    if intent == "signup" and (not GOOGLE_PUBLIC_SIGNUP_ENABLED or DEMO_MODE):
        if DEMO_MODE:
            raise HTTPException(409, "Google signup is available only during first-admin setup")
        with engine.connect() as conn:
            users_exist = conn.execute(text("SELECT COUNT(*) FROM users")).scalar() > 0
        if users_exist:
            raise HTTPException(409, "Google signup is available only during first-admin setup")

    state = secrets.token_urlsafe(32)
    redirect_uri = os.getenv(
        "GOOGLE_LOGIN_REDIRECT_URI",
        str(request.url_for("google_login_callback")),
    )
    try:
        authorization_url = google_login_authorize_url(state, redirect_uri)
    except RuntimeError as exc:
        raise HTTPException(503, str(exc)) from exc
    with engine.begin() as conn:
        conn.execute(text("""INSERT INTO oauth_states
            (id,provider,state,redirect_uri,created_at)
            VALUES (:id,:provider,:state,:redirect,:now)"""), {
                "id": str(uuid.uuid4()), "provider": provider, "state": state,
                "redirect": redirect_uri, "now": utcnow(),
        })
    response = RedirectResponse(authorization_url, status_code=302)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.set_cookie(
        "google_oauth_state",
        state,
        max_age=600,
        path="/api/auth/google/callback",
        secure=redirect_uri.lower().startswith("https://"),
        httponly=True,
        samesite="lax",
    )
    return response


@app.get("/api/auth/google/callback", name="google_login_callback")
def google_login_callback(
    request: Request,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
):
    secure_cookie = request.url.scheme == "https"
    state_cookie = request.cookies.get("google_oauth_state", "")
    if not state or not state_cookie or not hmac.compare_digest(state, state_cookie):
        return google_login_redirect(error="google_invalid_state", secure_cookie=secure_cookie)
    with engine.begin() as conn:
        row = conn.execute(text("""DELETE FROM oauth_states
            WHERE provider IN ('google_login','google_signup') AND state=:state
            RETURNING provider,redirect_uri,created_at"""), {"state": state}).mappings().first()
    if not row:
        return google_login_redirect(
            error="google_invalid_state",
            secure_cookie=secure_cookie,
        )
    secure_cookie = row["redirect_uri"].lower().startswith("https://")
    if datetime.fromisoformat(row["created_at"]) < datetime.now(timezone.utc) - timedelta(minutes=10):
        return google_login_redirect(error="google_state_expired", secure_cookie=secure_cookie)
    if error or not code:
        return google_login_redirect(error="google_sign_in_cancelled", secure_cookie=secure_cookie)

    try:
        profile = exchange_google_login_code(code, row["redirect_uri"])
    except (httpx.HTTPError, RuntimeError, ValueError):
        return google_login_redirect(error="google_provider_error", secure_cookie=secure_cookie)
    profile_email = profile.get("email")
    email = profile_email.strip().lower() if isinstance(profile_email, str) else ""
    if not email or profile.get("email_verified") is not True:
        return google_login_redirect(error="google_unverified_email", secure_cookie=secure_cookie)
    if row["provider"] == "google_signup":
        if GOOGLE_PUBLIC_SIGNUP_ENABLED and not DEMO_MODE:
            if GOOGLE_ALLOWED_DOMAINS:
                email_domain = email.rsplit("@", 1)[-1].lower()
                hosted_domain = str(profile.get("hd") or "").strip().lower()
                if email_domain not in GOOGLE_ALLOWED_DOMAINS or (
                    hosted_domain and hosted_domain not in GOOGLE_ALLOWED_DOMAINS
                ):
                    return google_login_redirect(
                        error="google_signup_unavailable",
                        secure_cookie=secure_cookie,
                    )
            with engine.begin() as conn:
                lock_workspace_setup(conn)
                user = conn.execute(
                    text("SELECT id, role FROM users WHERE email=:email"),
                    {"email": email},
                ).mappings().first()
                created_user = user is None
                if created_user:
                    users_exist = conn.execute(
                        text("SELECT COUNT(*) FROM users")
                    ).scalar() > 0
                    role = "recruiter" if users_exist else "admin"
                    user_id = str(uuid.uuid4())
                    profile_name = profile.get("name")
                    display_name = (
                        profile_name.strip()[:120]
                        if isinstance(profile_name, str) and profile_name.strip()
                        else email.split("@", 1)[0][:120]
                    )
                    conn.execute(text("""INSERT INTO users
                        (id,email,password_hash,display_name,role,created_at)
                        VALUES (:id,:email,:password,:name,:role,:now)"""), {
                            "id": user_id,
                            "email": email,
                            "password": pwd_context.hash(secrets.token_urlsafe(48)),
                            "name": display_name,
                            "role": role,
                            "now": utcnow(),
                    })
                else:
                    user_id = user["id"]
                    role = user["role"]
            if created_user:
                audit(
                    "system:google_signup",
                    "workspace.admin.created" if role == "admin" else "workspace.user.created",
                    "user",
                    user_id,
                    {"provider": "google", "role": role},
                )
        else:
            if DEMO_MODE:
                return google_login_redirect(
                    error="google_signup_unavailable",
                    secure_cookie=secure_cookie,
                )
            with engine.begin() as conn:
                users_exist = conn.execute(
                    text("SELECT COUNT(*) FROM users")
                ).scalar() > 0
                if users_exist:
                    return google_login_redirect(
                        error="google_signup_unavailable",
                        secure_cookie=secure_cookie,
                    )
                lock_workspace_setup(conn)
                users_exist = conn.execute(
                    text("SELECT COUNT(*) FROM users")
                ).scalar() > 0
                if users_exist:
                    return google_login_redirect(
                        error="google_signup_unavailable",
                        secure_cookie=secure_cookie,
                    )
                user_id = str(uuid.uuid4())
                profile_name = profile.get("name")
                display_name = (
                    profile_name.strip()[:120]
                    if isinstance(profile_name, str) and profile_name.strip()
                    else email.split("@", 1)[0][:120]
                )
                conn.execute(text("""INSERT INTO users
                    (id,email,password_hash,display_name,role,created_at)
                    VALUES (:id,:email,:password,:name,'admin',:now)"""), {
                        "id": user_id,
                        "email": email,
                        "password": pwd_context.hash(secrets.token_urlsafe(48)),
                        "name": display_name,
                        "now": utcnow(),
                })
            audit(
                "system:google_signup",
                "workspace.admin.created",
                "user",
                user_id,
                {"provider": "google", "role": "admin"},
            )
    else:
        with engine.connect() as conn:
            user = conn.execute(text("SELECT email FROM users WHERE email=:email"), {
                "email": email,
            }).mappings().first()
        if not user:
            return google_login_redirect(
                error="google_account_not_registered",
                secure_cookie=secure_cookie,
            )

    raw_code = secrets.token_urlsafe(32)
    code_hash = hashlib.sha256(raw_code.encode()).hexdigest()
    with engine.begin() as conn:
        conn.execute(text("""INSERT INTO auth_login_codes
            (code_hash,email,expires_at,created_at)
            VALUES (:hash,:email,:expires,:now)"""), {
                "hash": code_hash, "email": email,
                "expires": (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat(),
                "now": utcnow(),
        })
    return google_login_redirect(login_code=raw_code, secure_cookie=secure_cookie)


@app.post("/api/auth/google/exchange")
def google_login_exchange(request: Request):
    origin = request.headers.get("origin")
    if not origin or origin.rstrip("/") != FRONTEND_URL:
        raise HTTPException(403, "Google sign-in exchange origin is not allowed")
    code = request.cookies.get("google_login_code", "")
    if not code:
        raise HTTPException(400, "Google sign-in code is missing or already used")
    code_hash = hashlib.sha256(code.encode()).hexdigest()
    with engine.begin() as conn:
        row = conn.execute(text("""DELETE FROM auth_login_codes
            WHERE code_hash=:hash RETURNING email,expires_at"""), {
                "hash": code_hash,
        }).mappings().first()
    if not row:
        raise HTTPException(400, "Google sign-in code is invalid or already used")
    if datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc):
        raise HTTPException(400, "Google sign-in code has expired")
    with engine.connect() as conn:
        user = conn.execute(text("SELECT * FROM users WHERE email=:email"), {
            "email": row["email"],
        }).mappings().first()
    if not user:
        raise HTTPException(401, "Google sign-in account is no longer active")
    response = JSONResponse({
        "access_token": create_token(user["email"], user["organization_id"]),
        "user": {
            key: user[key]
            for key in ("id", "email", "display_name", "role")
        },
    })
    response.delete_cookie(
        "google_login_code",
        path="/api/auth/google/exchange",
        secure=request.url.scheme == "https",
        httponly=True,
        samesite="lax",
    )
    return response


@app.post("/api/webhooks/{provider}")
async def mailbox_webhook(provider: str, request: Request):
    if provider not in {"gmail", "microsoft"}:
        raise HTTPException(404, "Unknown mailbox provider")
    secret = os.getenv("WEBHOOK_SECRET", "")
    body = await request.body()
    signature = request.headers.get("x-signature") or request.headers.get("x-hub-signature-256", "")
    if not secret:
        raise HTTPException(503, "Webhook signature validation is not configured")
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        raise HTTPException(401, "Invalid webhook signature")
    try:
        payload = json.loads(body or b"{}")
    except json.JSONDecodeError as exc:
        raise HTTPException(400, "Webhook body must be JSON") from exc
    notification_values = payload.get("value")
    first_notification = (
        notification_values[0]
        if isinstance(notification_values, list)
        and notification_values
        and isinstance(notification_values[0], dict)
        else {}
    )
    message_id = str(
        payload.get("messageId")
        or payload.get("message_id")
        or first_notification.get("resource")
        or ""
    )
    if not message_id:
        raise HTTPException(400, "Webhook message ID is missing")
    payload_hash = hashlib.sha256(body).hexdigest()
    with engine.begin() as conn:
        existing = conn.execute(text("""SELECT id FROM mailbox_messages
            WHERE provider=:provider AND message_id=:message"""), {
                "provider": provider, "message": message_id,
            }).mappings().first()
        if existing:
            return {"accepted": True, "duplicate": True, "message_id": message_id}
        conn.execute(text("""INSERT INTO mailbox_messages
            (id,provider,message_id,status,payload_hash,received_at)
            VALUES (:id,:provider,:message,'queued',:hash,:now)"""), {
                "id": str(uuid.uuid4()), "provider": provider, "message": message_id,
                "hash": payload_hash, "now": utcnow(),
        })
    audit(f"system:{provider}", "mailbox.webhook.received", "mailbox_message", message_id,
          {"provider": provider, "payload_hash": payload_hash})
    return {"accepted": True, "duplicate": False, "message_id": message_id}


@app.get("/api/processing/status")
def processing_status():
    with engine.connect() as conn:
        queued = conn.execute(text("""SELECT COUNT(*) FROM mailbox_messages
            WHERE status='queued'""")).scalar()
        in_progress = conn.execute(text("""SELECT COUNT(*) FROM processing_jobs
            WHERE status='in_progress'""")).scalar()
        failed = conn.execute(text("""SELECT COUNT(*) FROM processing_jobs
            WHERE status='failed'""")).scalar()
    return {"queueDepth": queued, "inProgress": in_progress, "failed": failed,
            "worker": "bounded demo worker; Redis-backed worker optional"}


@app.post("/api/auth/login")
def login(request: Request, payload: LoginRequest):
    client_host = request.client.host if request.client else "unknown"
    enforce_auth_rate_limit(f"login:{client_host}")
    with engine.connect() as conn:
        email = payload.email.strip().lower()
        row = conn.execute(text("SELECT * FROM users WHERE email=:email"), {"email": email}).mappings().first()
    if not row or not pwd_context.verify(payload.password, row["password_hash"]):
        record_auth_failure(f"login:{client_host}")
        raise HTTPException(status_code=401, detail="Invalid email or password")
    user_org_id = row.get("organization_id")
    return {
        "access_token": create_token(row["email"], user_org_id),
        "user": {k: row[k] for k in ("id", "email", "display_name", "role", "organization_id")},
    }


@app.get("/api/auth/bootstrap/status")
def bootstrap_status():
    with engine.connect() as conn:
        users_exist = conn.execute(text("SELECT COUNT(*) FROM users")).scalar() > 0
    setup_required = not users_exist and not DEMO_MODE
    google_login_enabled = bool(
        os.getenv("GOOGLE_CLIENT_ID") and os.getenv("GOOGLE_CLIENT_SECRET")
    )
    return {
        "setup_required": setup_required,
        "bootstrap_enabled": bool(os.getenv("BOOTSTRAP_TOKEN")),
        "google_login_enabled": google_login_enabled,
        "google_signup_enabled": google_login_enabled and (
            setup_required or (GOOGLE_PUBLIC_SIGNUP_ENABLED and not DEMO_MODE)
        ),
        "public_google_signup_enabled": GOOGLE_PUBLIC_SIGNUP_ENABLED and not DEMO_MODE,
    }


@app.post("/api/auth/bootstrap")
def bootstrap(request: Request, payload: BootstrapRequest):
    client_host = request.client.host if request.client else "unknown"
    enforce_auth_rate_limit(f"bootstrap:{client_host}")
    if DEMO_MODE:
        raise HTTPException(409, "First-user bootstrap is disabled in demo mode")
    configured_token = os.getenv("BOOTSTRAP_TOKEN", "")
    if not configured_token or not hmac.compare_digest(configured_token, payload.bootstrap_token):
        raise HTTPException(403, "Invalid or unavailable bootstrap token")
    email = payload.email.strip().lower()
    if "@" not in email or "." not in email.rsplit("@", 1)[-1]:
        raise HTTPException(422, "Enter a valid email address")
    org_id = os.getenv("BOOTSTRAP_ORGANIZATION_ID", "org-1")
    user_id = str(uuid.uuid4())
    with engine.begin() as conn:
        lock_workspace_setup(conn)
        users_exist = conn.execute(text("SELECT COUNT(*) FROM users")).scalar() > 0
        if users_exist:
            raise HTTPException(409, "Workspace already has an administrator")
        conn.execute(text("""INSERT INTO users
            (id,email,password_hash,display_name,role,organization_id,created_at)
            VALUES (:id,:email,:password,:display_name,'admin',:org_id,:now)"""), {
                "id": user_id, "email": email,
                "password": pwd_context.hash(payload.password),
                "display_name": payload.display_name.strip(),
                "org_id": org_id, "now": utcnow(),
        })
    audit("system:bootstrap", "workspace.admin.created", "user", user_id, {"email": email})
    return {
        "access_token": create_token(email, org_id),
        "user": {
            "id": user_id, "email": email,
            "display_name": payload.display_name.strip(), "role": "admin",
            "organization_id": org_id,
        },
    }


@app.get("/api/auth/me")
def me(request: Request):
    user = current_user(request)
    return {k: user[k] for k in ("id", "email", "display_name", "role")}


@app.post("/api/auth/logout")
def logout(request: Request):
    user = current_user(request)
    jti = getattr(request.state, "jti", None)
    if not jti:
        raise HTTPException(401, "Authentication required")
    with engine.begin() as conn:
        updated = conn.execute(text("""UPDATE auth_sessions
            SET revoked_at=:now WHERE jti=:jti AND user_id=:user
              AND revoked_at IS NULL"""), {
                "jti": jti, "user": user["id"], "now": utcnow(),
        })
    if updated.rowcount != 1:
        raise HTTPException(401, "Access token has already been revoked")
    return {"logged_out": True}


@app.get("/api/dashboard/summary")
def dashboard_summary(request: Request):
    user = current_user(request)
    org_id = user["organization_id"]
    with engine.connect() as conn:
        jobs = conn.execute(text("SELECT COUNT(*) FROM jobs WHERE organization_id=:org"), {"org": org_id}).scalar()
        applicants = conn.execute(text("SELECT COUNT(*) FROM applicants WHERE organization_id=:org"), {"org": org_id}).scalar()
        pending = conn.execute(text("SELECT COUNT(*) FROM action_proposals WHERE status='pending' AND organization_id=:org"), {"org": org_id}).scalar()
        documents_scanned = conn.execute(
            text("SELECT COUNT(*) FROM documents WHERE status='analysed' AND organization_id=:org"),
            {"org": org_id},
        ).scalar()
        queued_mail = conn.execute(
            text("SELECT COUNT(*) FROM mailbox_messages WHERE status='queued'")
        ).scalar()
        pending_drafts = conn.execute(
            text("SELECT COUNT(*) FROM email_drafts WHERE status='pending' AND organization_id=:org"),
            {"org": org_id},
        ).scalar()
    return {
        "jobs": jobs, "applicants": applicants, "pendingApprovals": pending,
        "documentsScanned": documents_scanned, "queuedMail": queued_mail,
        "pendingEmailDrafts": pending_drafts,
    }


@app.get("/api/jobs")
def list_jobs(request: Request):
    user = current_user(request)
    with engine.connect() as conn:
        rows = conn.execute(text("""SELECT * FROM jobs
            WHERE organization_id=:org ORDER BY created_at DESC"""), {
                "org": user["organization_id"],
        }).mappings().all()
    return [dict(r) for r in rows]


@app.post("/api/jobs")
def create_job(payload: JobRequest, request: Request):
    user = current_user(request)
    job_id = str(uuid.uuid4())
    with engine.begin() as conn:
        conn.execute(text("""INSERT INTO jobs
            (id,title,department,location,description,required_skills,preferred_skills,screening_rubric,status,organization_id,created_at)
            VALUES (:id,:title,:department,:location,:description,:required,:preferred,:rubric,'active',:org,:now)"""), {
                "id": job_id, "title": payload.title, "department": payload.department,
                "location": payload.location, "description": payload.description,
                "required": json.dumps(payload.required_skills),
                "preferred": json.dumps(payload.preferred_skills),
                "rubric": json.dumps(payload.screening_rubric),
                "org": user["organization_id"], "now": utcnow(),
        })
    audit(user["id"], "job.created", "job", job_id, {"title": payload.title})
    return {"id": job_id}


@app.get("/api/applicants")
def list_applicants(request: Request):
    user = current_user(request)
    with engine.connect() as conn:
        rows = conn.execute(text("""SELECT a.*, ap.id AS application_id, j.title AS job_title
            FROM applicants a LEFT JOIN applications ap ON ap.applicant_id=a.id
            LEFT JOIN jobs j ON j.id=ap.job_id
            WHERE a.organization_id=:org AND ap.organization_id=:org
              AND j.organization_id=:org
            ORDER BY a.created_at DESC"""), {"org": user["organization_id"]}).mappings().all()
    return [dict(r) for r in rows]


@app.post("/api/applicants")
def create_applicant(payload: ApplicantRequest, request: Request):
    user = current_user(request)
    applicant_id = str(uuid.uuid4())
    application_id = str(uuid.uuid4())
    with engine.begin() as conn:
        job_exists = conn.execute(
            text("SELECT 1 FROM jobs WHERE id=:id AND organization_id=:org"),
            {"id": payload.job_id, "org": user["organization_id"]},
        ).first()
        if not job_exists:
            raise HTTPException(404, "Job not found")
        conn.execute(text("INSERT INTO applicants (id,name,email,phone,status,organization_id,created_at) VALUES (:id,:name,:email,:phone,'new',:org,:now)"), {
            "id": applicant_id, "name": payload.name, "email": payload.email,
            "phone": payload.phone, "org": user["organization_id"], "now": utcnow(),
        })
        conn.execute(text("INSERT INTO applications (id,applicant_id,job_id,status,organization_id,created_at) VALUES (:id,:app,:job,'submitted',:org,:now)"), {
            "id": application_id, "app": applicant_id, "job": payload.job_id,
            "org": user["organization_id"], "now": utcnow(),
        })
    audit(user["id"], "applicant.created", "applicant", applicant_id, {"name": payload.name})
    return {"id": applicant_id, "application_id": application_id}


@app.delete("/api/applicants/{applicant_id}")
def delete_applicant(applicant_id: str, request: Request):
    user = require_role(request, "admin")
    org_id = user["organization_id"]
    with engine.begin() as conn:
        applicant = conn.execute(text("""SELECT id FROM applicants
            WHERE id=:id AND organization_id=:org"""), {
                "id": applicant_id, "org": org_id,
        }).first()
        if not applicant:
            raise HTTPException(404, "Applicant not found")
        application_ids = [
            row[0] for row in conn.execute(text("""SELECT id FROM applications
                WHERE applicant_id=:id AND organization_id=:org"""), {
                    "id": applicant_id, "org": org_id,
            }).all()
        ]
        document_rows = []
        for application_id in application_ids:
            document_rows.extend(conn.execute(text("""SELECT id,storage_key FROM documents
                WHERE application_id=:app AND organization_id=:org"""), {
                    "app": application_id, "org": org_id,
            }).mappings().all())
        for document in document_rows:
            document_id = document["id"]
            conn.execute(text("DELETE FROM security_findings WHERE document_id=:id"), {"id": document_id})
            conn.execute(text("DELETE FROM reader_results WHERE document_id=:id"), {"id": document_id})
            proposal_ids = [
                row[0] for row in conn.execute(text(
                    "SELECT id FROM action_proposals WHERE document_id=:id"
                ), {"id": document_id}).all()
            ]
            for proposal_id in proposal_ids:
                conn.execute(text("DELETE FROM approvals WHERE proposal_id=:id"), {
                    "id": proposal_id,
                })
            conn.execute(text("DELETE FROM action_proposals WHERE document_id=:id"), {"id": document_id})
        for application_id in application_ids:
            conn.execute(text("DELETE FROM email_drafts WHERE application_id=:id"), {
                "id": application_id,
            })
            conn.execute(text("DELETE FROM documents WHERE application_id=:id"), {
                "id": application_id,
            })
        conn.execute(text("DELETE FROM applications WHERE applicant_id=:id AND organization_id=:org"), {
            "id": applicant_id, "org": org_id,
        })
        conn.execute(text("DELETE FROM applicants WHERE id=:id AND organization_id=:org"), {
            "id": applicant_id, "org": org_id,
        })
    for document in document_rows:
        (UPLOAD_DIR / document["storage_key"]).unlink(missing_ok=True)
    audit(user["id"], "applicant.deleted", "applicant", applicant_id, {})
    return {"deleted": True, "id": applicant_id}


@app.post("/api/applications/{application_id}/documents")
async def upload_document(application_id: str, request: Request, file: UploadFile = File(...)):
    user = current_user(request)
    suffix = Path(file.filename or "upload").suffix.lower()
    if suffix not in {".pdf", ".docx"}:
        raise HTTPException(400, "Only PDF and DOCX resumes are accepted")
    content = await file.read(15 * 1024 * 1024 + 1)
    if len(content) > 15 * 1024 * 1024:
        raise HTTPException(413, "File exceeds 15 MB")
    try:
        extracted = extract_text(file.filename or "upload", content)
    except ValueError as exc:
        if "15 MB" in str(exc):
            raise HTTPException(413, str(exc)) from exc
        raise HTTPException(400, str(exc)) from exc
    with engine.connect() as conn:
        application = conn.execute(
            text("SELECT id FROM applications WHERE id=:id AND organization_id=:org"),
            {"id": application_id, "org": user["organization_id"]},
        ).first()
    if not application:
        raise HTTPException(404, "Application not found")

    document_id = str(uuid.uuid4())
    suffix = suffix or ".bin"
    storage_key = f"{document_id}{suffix}"
    try:
        (UPLOAD_DIR / storage_key).write_bytes(encrypt_file_content(content))
    except RuntimeError as exc:
        raise HTTPException(503, str(exc)) from exc
    sha = extracted["sha256"]
    page_count = len(extracted["pages"])
    with engine.begin() as conn:
        conn.execute(text("""INSERT INTO documents
            (id,application_id,storage_key,filename,sha256,page_count,status,organization_id,created_at)
            VALUES (:id,:app,:key,:filename,:sha,:pages,'uploaded',:org,:now)"""), {
                "id": document_id, "app": application_id, "key": storage_key,
                "filename": file.filename, "sha": sha, "pages": page_count,
                "org": user["organization_id"], "now": utcnow(),
        })
    audit(user["id"], "document.uploaded", "document", document_id, {"filename": file.filename})
    return {"id": document_id, "page_count": page_count}


@app.delete("/api/documents/{document_id}")
def delete_document(document_id: str, request: Request):
    user = require_role(request, "admin")
    with engine.begin() as conn:
        document = conn.execute(text("""SELECT id,storage_key FROM documents
            WHERE id=:id AND organization_id=:org"""), {
                "id": document_id, "org": user["organization_id"],
        }).mappings().first()
        if not document:
            raise HTTPException(404, "Document not found")
        conn.execute(text("DELETE FROM security_findings WHERE document_id=:id"), {"id": document_id})
        conn.execute(text("DELETE FROM reader_results WHERE document_id=:id"), {"id": document_id})
        proposal_ids = [
            row[0] for row in conn.execute(text(
                "SELECT id FROM action_proposals WHERE document_id=:id"
            ), {"id": document_id}).all()
        ]
        for proposal_id in proposal_ids:
            conn.execute(text("DELETE FROM approvals WHERE proposal_id=:id"), {
                "id": proposal_id,
            })
        conn.execute(text("DELETE FROM action_proposals WHERE document_id=:id"), {"id": document_id})
        conn.execute(text("DELETE FROM documents WHERE id=:id AND organization_id=:org"), {
            "id": document_id, "org": user["organization_id"],
        })
    (UPLOAD_DIR / document["storage_key"]).unlink(missing_ok=True)
    audit(user["id"], "document.deleted", "document", document_id, {})
    return {"deleted": True, "id": document_id}


@app.post("/api/documents/{document_id}/analyse")
def analyse_document(document_id: str, request: Request):
    user = current_user(request)
    with engine.connect() as conn:
        doc = conn.execute(text("""SELECT * FROM documents
            WHERE id=:id AND organization_id=:org"""), {
                "id": document_id, "org": user["organization_id"],
        }).mappings().first()
    if not doc:
        raise HTTPException(404, "Document not found")
    if doc["status"] == "analysed":
        raise HTTPException(409, "Document has already been analyzed")
    with engine.connect() as conn:
        job = conn.execute(text("""SELECT j.* FROM jobs j
            JOIN applications a ON a.job_id=j.id
            WHERE a.id=:application_id AND a.organization_id=:org
              AND j.organization_id=:org"""),
            {"application_id": doc["application_id"], "org": user["organization_id"]}).mappings().first()
    if not job:
        raise HTTPException(404, "The document's job rubric was not found")

    try:
        encrypted_content = (UPLOAD_DIR / doc["storage_key"]).read_bytes()
        extracted = extract_text(doc["filename"], decrypt_file_content(encrypted_content))
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(400, str(exc)) from exc

    segments = []
    for page in extracted["pages"]:
        page_text = page["text"]
        for chunk in bounded_chunks(page_text):
            segments.append((
                page["page"],
                chunk["text"],
                chunk["chunk"],
                page.get("kind", "text"),
                chunk["start_char"],
                chunk["end_char"],
            ))
    full_text = "\n".join(
        f"Page {page_no}\n{text}"
        for page_no, text, *_ in segments
    )
    findings = []
    overall = "SAFE"
    try:
        detector_name = model_router.detector_name()
    except DetectorConfigurationError as exc:
        raise HTTPException(503, str(exc)) from exc
    for page_no, segment, chunk_no, source_kind, start_char, end_char in segments:
        label, score, evidence = model_router.detect(segment)
        if label == "INJECTION":
            overall = "INJECTION"
        elif label == "MANIPULATION" and overall == "SAFE":
            overall = "MANIPULATION"
        finding_id = str(uuid.uuid4())
        match_location = model_router.locate_detector_match(segment, label)
        excerpt_start = start_char
        excerpt_end = end_char
        source_excerpt = segment[:500]
        if match_location:
            local_start, local_end = match_location
            excerpt_start = start_char + local_start
            excerpt_end = start_char + local_end
            source_excerpt = segment[
                max(0, local_start - 90):min(len(segment), local_end + 110)
            ]
        findings.append({
            "id": finding_id, "label": label, "score": score, "evidence": evidence,
            "page": page_no, "chunk": chunk_no, "source_kind": source_kind,
            "source_excerpt": source_excerpt,
            "start_char": excerpt_start, "end_char": excerpt_end,
        })

    if overall == "SAFE":
        # Reader extraction runs only after the detector reports no security risk.
        skills = []
        evidence = []
        configured_skills = json.loads(job["required_skills"] or "[]") + json.loads(job["preferred_skills"] or "[]")
        for skill in dict.fromkeys(configured_skills + ["Python", "FastAPI", "React", "SQL", "Docker", "Security", "Machine Learning"]):
            skill = str(skill).strip()
            if not skill:
                continue
            for page_no, page_text, chunk_no, source_kind, *_ in segments:
                start = page_text.lower().find(skill.lower())
                if start >= 0 and skill_claimed(page_text, skill, start):
                    skills.append(skill)
                    left, right = max(0, start - 90), min(len(page_text), start + len(skill) + 110)
                    evidence.append({
                        "type": "skill", "value": skill, "text": page_text[left:right].strip(),
                        "page": page_no, "chunk": chunk_no, "source_kind": source_kind,
                    })
                    break
        reader_payload = ReaderPayload(skills=list(dict.fromkeys(skills)), evidence=evidence).model_dump()
        if READER_BACKEND == "ollama":
            try:
                reader_payload = model_router.read(full_text).model_dump()
            except httpx.HTTPError as exc:
                raise HTTPException(503, f"Ollama Reader is unavailable: {exc}") from exc
            except RuntimeError as exc:
                raise HTTPException(502, str(exc)) from exc
    else:
        reader_payload = ReaderPayload(
            missing_evidence=[
                "Reader extraction skipped because detector review is required.",
            ],
        ).model_dump()
    try:
        validate_reader_evidence(reader_payload, segments)
    except ValueError as exc:
        raise HTTPException(502, f"Reader evidence validation failed: {exc}") from exc
    ats_result = build_ats_result(dict(job), reader_payload, overall)
    reader_id = str(uuid.uuid4())
    proposal_payload = {"candidate_skills": reader_payload["skills"], "finding_label": overall,
                        "ats_evidence_summary": {"engine_version": ats_result["engine_version"],
                                                 "score": ats_result["score"],
                                                 "required_missing": ats_result["required"]["missing"],
                                                 "preferred_missing": ats_result["preferred"]["missing"]}}
    action_hash = hashlib.sha256(json.dumps(proposal_payload, sort_keys=True).encode()).hexdigest()
    proposal_id = str(uuid.uuid4())
    action_type = "REQUEST_HUMAN_REVIEW" if overall != "SAFE" else "PREPARE_REVIEW_SUMMARY"
    policy_status = "requires_review" if overall != "SAFE" else "allowed"
    with engine.begin() as conn:
        for finding in findings:
            conn.execute(text("""INSERT INTO security_findings
                (id,document_id,label,score,evidence,page_no,chunk_no,source_kind,
                 source_excerpt,start_char,end_char,organization_id,created_at)
                VALUES (:id,:document,:label,:score,:evidence,:page,:chunk,:kind,
                 :excerpt,:start,:end,:org,:now)"""), {
                    "id": finding["id"], "document": document_id,
                    "label": finding["label"], "score": finding["score"],
                    "evidence": finding["evidence"], "page": finding["page"],
                    "chunk": finding["chunk"], "kind": finding["source_kind"],
                    "excerpt": finding["source_excerpt"],
                    "start": finding["start_char"], "end": finding["end_char"],
                    "org": user["organization_id"],
                    "now": utcnow(),
            })
        status_update = conn.execute(text("""UPDATE documents SET status='analysed'
            WHERE id=:id AND status='uploaded' AND organization_id=:org"""), {
            "id": document_id, "org": user["organization_id"],
        })
        if status_update.rowcount != 1:
            raise HTTPException(409, "Document is no longer awaiting analysis")
        conn.execute(text("""INSERT INTO reader_results
            (id,document_id,payload,validation_status,organization_id,created_at)
            VALUES (:id,:document,:payload,'valid',:org,:now)"""), {
                "id": reader_id, "document": document_id,
                "payload": json.dumps(reader_payload),
                "org": user["organization_id"], "now": utcnow(),
        })
        conn.execute(text("""UPDATE applications
            SET extracted_profile=:profile
            WHERE id=:application AND organization_id=:org"""), {
                "profile": json.dumps(reader_payload, sort_keys=True),
                "application": doc["application_id"],
                "org": user["organization_id"],
        })
        candidate_name = reader_payload.get("candidate_name")
        if isinstance(candidate_name, str) and candidate_name.strip():
            conn.execute(text("""UPDATE applicants
                SET name=:name
                WHERE id=(SELECT applicant_id FROM applications
                          WHERE id=:application AND organization_id=:org)
                  AND organization_id=:org
                  AND (name='' OR name LIKE '%@%')"""), {
                    "name": candidate_name.strip()[:120],
                    "application": doc["application_id"],
                    "org": user["organization_id"],
            })
        conn.execute(text("""INSERT INTO action_proposals
            (id,document_id,application_id,action_type,payload,action_hash,policy_status,
             expires_at,status,organization_id,created_at)
            VALUES (:id,:document,:app,:type,:payload,:hash,:policy,:expires,'pending',:org,:now)"""), {
                "id": proposal_id, "document": document_id, "app": doc["application_id"],
                "type": action_type, "payload": json.dumps(proposal_payload),
                "hash": action_hash, "policy": policy_status,
                "expires": (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat(),
                "org": user["organization_id"],
                "now": utcnow(),
        })
    audit(user["id"], "document.analysed", "document", document_id,
          {"overall": overall, "proposal_id": proposal_id})
    return {
        "document_id": document_id, "overall": overall, "findings": findings,
        "reader": reader_payload, "ats": ats_result, "proposal": {
            "id": proposal_id, "action_type": action_type,
            "payload": proposal_payload, "policy_status": policy_status,
        },
        "extraction": {
            "format": extracted["format"],
            "page_count": len(extracted["pages"]),
            "warnings": extracted["warnings"],
            "chunk_count": len(segments),
        },
        "detector": detector_name,
    }


@app.get("/api/documents/{document_id}/analysis")
def document_analysis(document_id: str, request: Request):
    user = current_user(request)
    org_id = user["organization_id"]
    with engine.connect() as conn:
        doc = conn.execute(text("""SELECT * FROM documents
            WHERE id=:id AND organization_id=:org"""), {
                "id": document_id, "org": org_id,
        }).mappings().first()
        findings = conn.execute(text("""SELECT * FROM security_findings
            WHERE document_id=:id AND organization_id=:org"""), {
                "id": document_id, "org": org_id,
        }).mappings().all()
        reader = conn.execute(text("""SELECT * FROM reader_results
            WHERE document_id=:id AND organization_id=:org"""), {
                "id": document_id, "org": org_id,
        }).mappings().first()
        proposal = conn.execute(text("""SELECT * FROM action_proposals
            WHERE document_id=:id AND organization_id=:org"""), {
                "id": document_id, "org": org_id,
        }).mappings().first()
        job = conn.execute(text("""SELECT j.* FROM jobs j JOIN applications a ON a.job_id=j.id
            JOIN documents d ON d.application_id=a.id
            WHERE d.id=:id AND d.organization_id=:org
              AND a.organization_id=:org AND j.organization_id=:org"""), {
                "id": document_id, "org": org_id,
        }).mappings().first()
    if not doc:
        raise HTTPException(404, "Document not found")
    reader_payload = json.loads(reader["payload"]) if reader else None
    labels = {r["label"] for r in findings}
    overall = "INJECTION" if "INJECTION" in labels else (
        "MANIPULATION" if "MANIPULATION" in labels else "SAFE"
    )
    return {
        "findings": [dict(r) for r in findings],
        "reader": reader_payload,
        "ats": build_ats_result(dict(job), reader_payload, overall) if job and reader_payload else None,
        "proposal": dict(proposal) if proposal else None,
    }


@app.post("/api/mailbox/agent/process")
def process_mailbox_agent(request: Request):
    user = current_user(request)
    with engine.connect() as conn:
        queue_items = conn.execute(text("""SELECT id,application_id
            FROM resume_review_queue
            WHERE status='pending_review' AND application_id IS NOT NULL
            ORDER BY received_at ASC LIMIT 25""")).mappings().all()

    runs = []
    for item in queue_items:
        runtime = AgentRuntime(
            model_router,
            trace=AgentTrace(engine),
            checkpoint=CheckpointStore(engine),
        )

        def assign_resume(item_id: str, application_id: str):
            return assign_mailbox_resume(
                item_id,
                MailboxAssignmentRequest(application_id=application_id),
                request,
            )

        def analyze_document(document_id: str):
            return analyse_document(document_id, request)

        runtime.register_tool(ToolSpec(
            name="assign_resume",
            description="Assign a queued email resume to an existing application.",
            input_schema={
                "type": "object",
                "required": ["item_id", "application_id"],
            },
            output_schema={"type": "object", "required": ["document_id"]},
            handler=assign_resume,
        ))
        runtime.register_tool(ToolSpec(
            name="analyse_document",
            description="Extract, detect, read, and propose review for a resume.",
            input_schema={"type": "object", "required": ["document_id"]},
            output_schema={"type": "object", "required": ["overall", "reader"]},
            handler=analyze_document,
        ))
        runs.append(runtime.run(
            "Assign the queued resume and run the security/reader analysis.",
            {
                "item_id": item["id"],
                "application_id": item["application_id"],
                "default_tool_calls": [
                    {
                        "tool": "assign_resume",
                        "arguments": {
                            "item_id": item["id"],
                            "application_id": item["application_id"],
                        },
                    },
                    {
                        "tool": "analyse_document",
                        "arguments": {"document_id": "$assign_resume.document_id"},
                    },
                ],
            },
        ))

    audit(user["id"], "mailbox.agent.processed", "mailbox", "gmail", {
        "processed": len(runs),
    })
    return {"processed": len(runs), "runs": runs}


@app.get("/api/agent/runs")
def list_agent_runs(request: Request):
    current_user(request)
    with engine.connect() as conn:
        checkpoints = conn.execute(text("""SELECT run_id,state,completed_tools,
            input_hash,output_hash,retry_count,model_versions,prompt_versions,
            approval_state,created_at FROM agent_checkpoints
            ORDER BY created_at DESC LIMIT 100""")).mappings().all()
        traces = conn.execute(text("""SELECT run_id,step,tool_name,model_name,status,
            input_hash,output_hash,latency_ms,metadata,created_at
            FROM agent_trace ORDER BY created_at DESC LIMIT 500""")).mappings().all()
    by_run = {}
    for row in traces:
        by_run.setdefault(row["run_id"], []).append(dict(row))
    return [
        {
            **dict(checkpoint),
            "completed_tools": json.loads(checkpoint["completed_tools"] or "[]"),
            "model_versions": json.loads(checkpoint["model_versions"] or "{}"),
            "prompt_versions": json.loads(checkpoint["prompt_versions"] or "{}"),
            "trace": by_run.get(checkpoint["run_id"], []),
        }
        for checkpoint in checkpoints
    ]


@app.get("/api/approvals")
def list_approvals(request: Request):
    user = current_user(request)
    with engine.connect() as conn:
        rows = conn.execute(text("""SELECT p.*, d.filename
            FROM action_proposals p LEFT JOIN documents d ON d.id=p.document_id
            WHERE p.organization_id=:org AND d.organization_id=:org
            ORDER BY p.created_at DESC"""), {
                "org": user["organization_id"],
        }).mappings().all()
    return [dict(r) for r in rows]


class ApprovalRequest(BaseModel):
    decision: str
    comments: str = ""


@app.post("/api/approvals/{proposal_id}/{decision}")
def decide_approval(
    proposal_id: str,
    decision: str,
    request: Request,
    payload: ApprovalRequest | None = None,
):
    if decision not in ("approve", "reject"):
        raise HTTPException(400, "Decision must be approve or reject")
    user = current_user(request)
    next_status = "approved" if decision == "approve" else "rejected"
    approval_id = str(uuid.uuid4())
    with engine.begin() as conn:
        proposal = conn.execute(text("""SELECT * FROM action_proposals
            WHERE id=:id AND organization_id=:org"""), {
                "id": proposal_id, "org": user["organization_id"],
        }).mappings().first()
        if not proposal:
            raise HTTPException(404, "Proposal not found")
        if proposal["status"] != "pending":
            raise HTTPException(409, "Proposal is no longer pending")
        if datetime.fromisoformat(proposal["expires_at"]) < datetime.now(timezone.utc):
            raise HTTPException(409, "Proposal has expired")
        updated = conn.execute(
            text("""UPDATE action_proposals SET status=:status
                WHERE id=:id AND status='pending' AND organization_id=:org"""),
            {"status": next_status, "id": proposal_id, "org": user["organization_id"]},
        )
        if updated.rowcount != 1:
            raise HTTPException(409, "Proposal is no longer pending")
        conn.execute(text("""INSERT INTO approvals
            (id,proposal_id,approver_id,decision,action_hash,organization_id,decided_at)
            VALUES (:id,:proposal,:approver,:decision,:hash,:org,:now)"""), {
                "id": approval_id, "proposal": proposal_id, "approver": user["id"],
                "decision": decision, "hash": proposal["action_hash"],
                "org": user["organization_id"], "now": utcnow(),
        })
    event_type = "proposal.approved" if decision == "approve" else "proposal.rejected"
    audit(user["id"], event_type, "action_proposal", proposal_id,
          {"action_hash": proposal["action_hash"], "comments": payload.comments if payload else ""})
    return {"id": approval_id, "status": next_status}


class EmailDraftRequest(BaseModel):
    template_id: str
    recipient: str | None = None
    context: dict = Field(default_factory=dict)


@app.post("/api/applications/{application_id}/email-drafts")
def create_email_draft(application_id: str, payload: EmailDraftRequest, request: Request):
    user = current_user(request)
    allowed_templates = {"follow-up", "interview", "status-update"}
    if payload.template_id not in allowed_templates:
        raise HTTPException(400, "Template ID is not approved")
    with engine.connect() as conn:
        application = conn.execute(text("""SELECT a.id, p.email
            FROM applications a JOIN applicants p ON p.id=a.applicant_id
            WHERE a.id=:id AND a.organization_id=:org"""), {
                "id": application_id, "org": user["organization_id"],
        }).mappings().first()
    if not application:
        raise HTTPException(404, "Application not found")
    recipient = application["email"]
    if not recipient:
        raise HTTPException(422, "The applicant does not have an email address")
    try:
        draft = model_router.draft(
            payload.template_id,
            recipient,
            payload.context,
        )
    except RuntimeError as exc:
        raise HTTPException(503, str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"NVIDIA Writer request failed: {exc}") from exc
    content_hash = hashlib.sha256(
        json.dumps(draft.model_dump(), sort_keys=True).encode()
    ).hexdigest()
    draft_id = str(uuid.uuid4())
    with engine.begin() as conn:
        conn.execute(text("""INSERT INTO email_drafts
            (id,application_id,template_id,recipient,subject,body,content_hash,status,
             approver_id,provider_message_id,creator_id,organization_id,created_at)
            VALUES (:id,:application,:template,:recipient,:subject,:body,:hash,'pending',
             NULL,NULL,:creator,:org,:now)"""), {
                "id": draft_id, "application": application_id,
                "template": draft.template_id, "recipient": recipient,
                "subject": draft.subject, "body": draft.body,
                "hash": content_hash, "creator": user["id"],
                "org": user["organization_id"], "now": utcnow(),
        })
    audit(user["id"], "email_draft.created", "email_draft", draft_id,
          {"template_id": draft.template_id, "content_hash": content_hash})
    return draft.model_dump() | {"id": draft_id, "content_hash": content_hash, "status": "pending"}


@app.get("/api/email-drafts")
def list_email_drafts(request: Request):
    user = current_user(request)
    with engine.connect() as conn:
        rows = conn.execute(text("""SELECT * FROM email_drafts
            WHERE organization_id=:org ORDER BY created_at DESC"""), {
                "org": user["organization_id"],
        }).mappings().all()
    return [dict(row) for row in rows]


@app.post("/api/email-drafts/{draft_id}/approve")
def approve_email_draft(draft_id: str, request: Request):
    user = require_role(request, "admin")
    with engine.begin() as conn:
        draft = conn.execute(text("""SELECT * FROM email_drafts
            WHERE id=:id AND organization_id=:org"""), {
                "id": draft_id, "org": user["organization_id"],
        }).mappings().first()
        if not draft:
            raise HTTPException(404, "Email draft not found")
        if draft["status"] != "pending":
            raise HTTPException(409, "Email draft is no longer pending")
        if draft["creator_id"] == user["id"]:
            raise HTTPException(403, "Draft creators cannot approve their own drafts")
        expected_hash = hashlib.sha256(json.dumps({
            "template_id": draft["template_id"],
            "subject": draft["subject"],
            "body": draft["body"],
            "recipient": draft["recipient"],
        }, sort_keys=True).encode()).hexdigest()
        if not hmac.compare_digest(expected_hash, draft["content_hash"]):
            raise HTTPException(409, "Email draft content changed after generation")
        conn.execute(text("""UPDATE email_drafts SET status='approved',
            approver_id=:approver WHERE id=:id"""), {
                "approver": user["id"], "id": draft_id,
        })
    audit(user["id"], "email_draft.approved", "email_draft", draft_id,
          {"content_hash": draft["content_hash"]})
    return {"id": draft_id, "status": "approved", "provider_message_id": None}


@app.post("/api/email-drafts/{draft_id}/send")
def send_email_draft(draft_id: str, request: Request):
    user = current_user(request)
    with engine.begin() as conn:
        draft = conn.execute(text("""SELECT * FROM email_drafts
            WHERE id=:id AND organization_id=:org"""), {
                "id": draft_id, "org": user["organization_id"],
        }).mappings().first()
        if not draft:
            raise HTTPException(404, "Email draft not found")
        if draft["status"] == "sent":
            raise HTTPException(409, "This email draft has already been sent")
        if draft["status"] != "approved":
            raise HTTPException(409, "Exact-content approval is required before sending")
    raise HTTPException(501, "Approved mail send requires a configured provider credential and delivery adapter")


@app.get("/api/audit-events")
def audit_events(request: Request):
    user = current_user(request)
    with engine.connect() as conn:
        rows = conn.execute(text("""SELECT * FROM audit_events
            WHERE organization_id=:org
            ORDER BY created_at DESC LIMIT 200"""), {
                "org": user["organization_id"],
        }).mappings().all()
    return [dict(r) for r in rows]


@app.get("/api/monitoring")
def monitoring_history(limit: int = Query(default=200, ge=1, le=500)):
    cutoff = (
        datetime.now(timezone.utc) - timedelta(days=MONITORING_RETENTION_DAYS)
    ).isoformat()
    with engine.connect() as conn:
        events = conn.execute(text("""
            SELECT e.id, e.session_id, e.event_type, e.route, e.summary, e.created_at,
                COALESCE(u.display_name, 'Workspace user') AS actor
            FROM monitoring_events e
            LEFT JOIN users u ON u.id = e.actor_id
            WHERE e.created_at >= :cutoff
            ORDER BY e.created_at DESC LIMIT :limit
        """), {"limit": limit, "cutoff": cutoff}).mappings().all()
        issues = conn.execute(text("""
            SELECT i.id, i.session_id, i.title, i.description, i.route, i.status,
                i.created_at, COALESCE(u.display_name, 'Workspace user') AS reporter
            FROM monitoring_issues i
            LEFT JOIN users u ON u.id = i.reporter_id
            WHERE i.created_at >= :cutoff
            ORDER BY i.created_at DESC LIMIT :limit
        """), {"limit": limit, "cutoff": cutoff}).mappings().all()
    return {
        "events": [dict(event) for event in events],
        "issues": [dict(issue) for issue in issues],
        "retention_days": MONITORING_RETENTION_DAYS,
    }


@app.post("/api/monitoring/events")
def create_monitoring_event(payload: MonitoringEventRequest, request: Request):
    user = current_user(request)
    enforce_monitoring_rate_limit(user["id"], "events", MONITORING_EVENT_RATE_LIMIT)
    event = {
        "id": str(uuid.uuid4()),
        "session_id": str(payload.session_id),
        "actor_id": user["id"],
        "event_type": payload.event_type,
        "route": sanitize_monitoring_route(payload.route),
        "summary": sanitize_monitoring_text(payload.summary, 500),
        "created_at": utcnow(),
    }
    with engine.begin() as conn:
        conn.execute(text("""
            INSERT INTO monitoring_events
                (id, session_id, actor_id, event_type, route, summary, created_at)
            VALUES
                (:id, :session_id, :actor_id, :event_type, :route, :summary, :created_at)
        """), event)
    return {"id": event["id"], "created_at": event["created_at"]}


@app.post("/api/monitoring/issues")
def create_monitoring_issue(payload: MonitoringIssueRequest, request: Request):
    user = current_user(request)
    enforce_monitoring_rate_limit(user["id"], "issues", MONITORING_ISSUE_RATE_LIMIT)
    issue = {
        "id": str(uuid.uuid4()),
        "session_id": str(payload.session_id) if payload.session_id else None,
        "reporter_id": user["id"],
        "title": sanitize_monitoring_text(payload.title, 160),
        "description": sanitize_monitoring_text(payload.description, 5000),
        "route": sanitize_monitoring_route(payload.route),
        "status": "open",
        "created_at": utcnow(),
    }
    with engine.begin() as conn:
        conn.execute(text("""
            INSERT INTO monitoring_issues
                (id, session_id, reporter_id, title, description, route, status, created_at)
            VALUES
                (:id, :session_id, :reporter_id, :title, :description, :route, :status, :created_at)
        """), issue)
    return {"id": issue["id"], "status": issue["status"], "created_at": issue["created_at"]}


@app.delete("/api/monitoring/issues/{issue_id}")
def delete_monitoring_issue(issue_id: str, request: Request):
    user = current_user(request)
    if user["role"] != "admin":
        raise HTTPException(403, "Only administrators can delete reported issues")
    with engine.begin() as conn:
        deleted = conn.execute(
            text("DELETE FROM monitoring_issues WHERE id=:id"),
            {"id": issue_id},
        )
    if deleted.rowcount != 1:
        raise HTTPException(404, "Issue not found")
    audit(user["id"], "monitoring.issue.deleted", "monitoring_issue", issue_id, {})
    return {"deleted": True, "id": issue_id}
