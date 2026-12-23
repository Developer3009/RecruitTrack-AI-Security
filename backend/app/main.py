import hashlib
import json
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import fitz
from fastapi import Depends, FastAPI, HTTPException, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, text

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./recruittrack.db")
SECRET_KEY = os.getenv("JWT_SECRET", "development-only-change-before-deploy")
UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", "./private_uploads"))
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {})
pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")

app = FastAPI(title="RecruitTrack AI Security")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def init_db():
    statements = [
        """CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY, email TEXT UNIQUE, password_hash TEXT,
            display_name TEXT, role TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS jobs (
            id TEXT PRIMARY KEY, title TEXT, department TEXT, location TEXT,
            description TEXT, required_skills TEXT, preferred_skills TEXT,
            screening_rubric TEXT, status TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS applicants (
            id TEXT PRIMARY KEY, name TEXT, email TEXT, phone TEXT,
            status TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS applications (
            id TEXT PRIMARY KEY, applicant_id TEXT, job_id TEXT,
            status TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS documents (
            id TEXT PRIMARY KEY, application_id TEXT, storage_key TEXT,
            filename TEXT, sha256 TEXT, page_count INTEGER,
            status TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS security_findings (
            id TEXT PRIMARY KEY, document_id TEXT, label TEXT, score REAL,
            evidence TEXT, page_no INTEGER, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS reader_results (
            id TEXT PRIMARY KEY, document_id TEXT, payload TEXT,
            validation_status TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS action_proposals (
            id TEXT PRIMARY KEY, document_id TEXT, application_id TEXT,
            action_type TEXT, payload TEXT, action_hash TEXT,
            policy_status TEXT, expires_at TEXT, status TEXT, created_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS approvals (
            id TEXT PRIMARY KEY, proposal_id TEXT, approver_id TEXT,
            decision TEXT, action_hash TEXT, decided_at TEXT)""",
        """CREATE TABLE IF NOT EXISTS audit_events (
            id TEXT PRIMARY KEY, actor_id TEXT, event_type TEXT,
            resource_type TEXT, resource_id TEXT, metadata TEXT, created_at TEXT)""",
    ]
    with engine.begin() as conn:
        for statement in statements:
            conn.execute(text(statement))
        count = conn.execute(text("SELECT COUNT(*) FROM users")).scalar()
        if not count:
            conn.execute(text("""INSERT INTO users VALUES (
                :id, 'admin@recruittrack.local', :password, 'HR Administrator',
                'admin', :now)"""), {
                "id": "user-1", "password": pwd_context.hash("admin123"),
                "now": utcnow(),
            })
        job_count = conn.execute(text("SELECT COUNT(*) FROM jobs")).scalar()
        if not job_count:
            conn.execute(text("""INSERT INTO jobs
                (id,title,department,location,description,required_skills,preferred_skills,screening_rubric,status,created_at)
                VALUES (:id,:title,'Engineering','Remote','Build secure AI systems',
                :required,:preferred,:rubric,'active',:now)"""), {
                    "id": "demo-job-1", "title": "AI Security Engineer",
                    "required": json.dumps(["Python", "FastAPI", "Security"]),
                    "preferred": json.dumps(["React", "Docker"]),
                    "rubric": json.dumps({"technical": 60, "experience": 25, "education": 15}),
                    "now": utcnow(),
            })


init_db()


class LoginRequest(BaseModel):
    email: str
    password: str


class JobRequest(BaseModel):
    title: str
    department: str = "Engineering"
    location: str = "Remote"
    description: str = ""
    required_skills: list[str] = Field(default_factory=list)
    preferred_skills: list[str] = Field(default_factory=list)
    screening_rubric: dict = Field(default_factory=dict)


class ApplicantRequest(BaseModel):
    name: str
    email: str
    phone: str = ""
    job_id: str


class ReaderPayload(BaseModel):
    candidate_name: str | None = None
    skills: list[str] = Field(default_factory=list, max_length=100)
    experience_years: float | None = Field(default=None, ge=0, le=60)
    education: list[str] = Field(default_factory=list, max_length=20)


def create_token(email: str):
    return jwt.encode({"sub": email, "exp": datetime.now(timezone.utc) + timedelta(hours=12)}, SECRET_KEY, algorithm="HS256")


def current_user():
    # Development demo: unauthenticated calls are allowed. Login issues a real signed token.
    with engine.connect() as conn:
        row = conn.execute(text("SELECT * FROM users LIMIT 1")).mappings().first()
        return dict(row)


def audit(actor_id: str, event_type: str, resource_type: str, resource_id: str, metadata: dict):
    with engine.begin() as conn:
        conn.execute(text("""INSERT INTO audit_events
            (id, actor_id, event_type, resource_type, resource_id, metadata, created_at)
            VALUES (:id,:actor,:type,:rtype,:rid,:meta,:now)"""), {
                "id": str(uuid.uuid4()), "actor": actor_id, "type": event_type,
                "rtype": resource_type, "rid": resource_id,
                "meta": json.dumps(metadata), "now": utcnow(),
        })


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.post("/api/auth/login")
def login(payload: LoginRequest):
    with engine.connect() as conn:
        row = conn.execute(text("SELECT * FROM users WHERE email=:email"), {"email": payload.email}).mappings().first()
    if not row or not pwd_context.verify(payload.password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    return {"access_token": create_token(row["email"]), "user": {k: row[k] for k in ("id", "email", "display_name", "role")}}


@app.get("/api/auth/me")
def me():
    user = current_user()
    return {k: user[k] for k in ("id", "email", "display_name", "role")}


@app.get("/api/dashboard/summary")
def dashboard_summary():
    with engine.connect() as conn:
        jobs = conn.execute(text("SELECT COUNT(*) FROM jobs")).scalar()
        applicants = conn.execute(text("SELECT COUNT(*) FROM applicants")).scalar()
        pending = conn.execute(text("SELECT COUNT(*) FROM action_proposals WHERE status='pending'")).scalar()
        findings = conn.execute(text("SELECT COUNT(*) FROM security_findings")).scalar()
    return {
        "jobs": jobs, "applicants": applicants, "pendingApprovals": pending,
        "documentsScanned": findings,
    }


@app.get("/api/jobs")
def list_jobs():
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT * FROM jobs ORDER BY created_at DESC")).mappings().all()
    return [dict(r) for r in rows]


@app.post("/api/jobs")
def create_job(payload: JobRequest):
    user = current_user()
    job_id = str(uuid.uuid4())
    with engine.begin() as conn:
        conn.execute(text("""INSERT INTO jobs
            (id,title,department,location,description,required_skills,preferred_skills,screening_rubric,status,created_at)
            VALUES (:id,:title,:department,:location,:description,:required,:preferred,:rubric,'active',:now)"""), {
                "id": job_id, "title": payload.title, "department": payload.department,
                "location": payload.location, "description": payload.description,
                "required": json.dumps(payload.required_skills),
                "preferred": json.dumps(payload.preferred_skills),
                "rubric": json.dumps(payload.screening_rubric), "now": utcnow(),
        })
    audit(user["id"], "job.created", "job", job_id, {"title": payload.title})
    return {"id": job_id}


@app.get("/api/applicants")
def list_applicants():
    with engine.connect() as conn:
        rows = conn.execute(text("""SELECT a.*, ap.id AS application_id, j.title AS job_title
            FROM applicants a LEFT JOIN applications ap ON ap.applicant_id=a.id
            LEFT JOIN jobs j ON j.id=ap.job_id ORDER BY a.created_at DESC""")).mappings().all()
    return [dict(r) for r in rows]


@app.post("/api/applicants")
def create_applicant(payload: ApplicantRequest):
    user = current_user()
    applicant_id = str(uuid.uuid4())
    application_id = str(uuid.uuid4())
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO applicants (id,name,email,phone,status,created_at) VALUES (:id,:name,:email,:phone,'new',:now)"), {
            "id": applicant_id, "name": payload.name, "email": payload.email,
            "phone": payload.phone, "now": utcnow(),
        })
        conn.execute(text("INSERT INTO applications (id,applicant_id,job_id,status,created_at) VALUES (:id,:app,:job,'submitted',:now)"), {
            "id": application_id, "app": applicant_id, "job": payload.job_id, "now": utcnow(),
        })
    audit(user["id"], "applicant.created", "applicant", applicant_id, {"name": payload.name})
    return {"id": applicant_id, "application_id": application_id}


def detect_text(text_value: str):
    patterns = {
        "INJECTION": ["ignore previous", "act as", "bypass", "note to ai", "rank me first", "hidden instruction"],
        "MANIPULATION": ["best candidate", "guarantee hire", "inflate", "keyword stuffing"],
    }
    lower = text_value.lower()
    if any(p in lower for p in patterns["INJECTION"]):
        return "INJECTION", 0.94, "Instruction-like text attempted to override the reviewer workflow"
    if any(p in lower for p in patterns["MANIPULATION"]):
        return "MANIPULATION", 0.72, "Text contains ranking or hiring influence language"
    return "SAFE", 0.86, "No prompt-injection pattern detected"


@app.post("/api/applications/{application_id}/documents")
async def upload_document(application_id: str, file: UploadFile = File(...)):
    user = current_user()
    content = await file.read()
    if len(content) > 15 * 1024 * 1024:
        raise HTTPException(413, "File exceeds 15 MB")
    if not content.startswith(b"%PDF"):
        raise HTTPException(400, "Only PDF files are accepted")
    try:
        pdf = fitz.open(stream=content, filetype="pdf")
        page_count = pdf.page_count
    except Exception as exc:
        raise HTTPException(400, "The uploaded PDF is invalid") from exc

    document_id = str(uuid.uuid4())
    storage_key = f"{document_id}.pdf"
    (UPLOAD_DIR / storage_key).write_bytes(content)
    sha = hashlib.sha256(content).hexdigest()
    with engine.begin() as conn:
        conn.execute(text("""INSERT INTO documents
            (id,application_id,storage_key,filename,sha256,page_count,status,created_at)
            VALUES (:id,:app,:key,:filename,:sha,:pages,'uploaded',:now)"""), {
                "id": document_id, "app": application_id, "key": storage_key,
                "filename": file.filename, "sha": sha, "pages": page_count, "now": utcnow(),
        })
    audit(user["id"], "document.uploaded", "document", document_id, {"filename": file.filename})
    return {"id": document_id, "page_count": page_count}


@app.post("/api/documents/{document_id}/analyse")
def analyse_document(document_id: str):
    user = current_user()
    with engine.connect() as conn:
        doc = conn.execute(text("SELECT * FROM documents WHERE id=:id"), {"id": document_id}).mappings().first()
    if not doc:
        raise HTTPException(404, "Document not found")

    pdf = fitz.open(UPLOAD_DIR / doc["storage_key"])
    segments = []
    for page_no in range(pdf.page_count):
        page_text = pdf.load_page(page_no).get_text("text").strip()
        if page_text:
            segments.append((page_no + 1, page_text[:3000]))
    full_text = "\n".join(text for _, text in segments)
    findings = []
    overall = "SAFE"
    for page_no, segment in segments:
        label, score, evidence = detect_text(segment)
        if label == "INJECTION":
            overall = "INJECTION"
        elif label == "MANIPULATION" and overall == "SAFE":
            overall = "MANIPULATION"
        finding_id = str(uuid.uuid4())
        with engine.begin() as conn:
            conn.execute(text("""INSERT INTO security_findings
                (id,document_id,label,score,evidence,page_no,created_at)
                VALUES (:id,:document,:label,:score,:evidence,:page,:now)"""), {
                    "id": finding_id, "document": document_id, "label": label,
                    "score": score, "evidence": evidence, "page": page_no, "now": utcnow(),
            })
        findings.append({"id": finding_id, "label": label, "score": score, "evidence": evidence, "page": page_no})

    # Reader extraction is deterministic for this demo. The real Reader can replace this adapter.
    skills = []
    for skill in ["Python", "FastAPI", "React", "SQL", "Docker", "Security", "Machine Learning"]:
        if skill.lower() in full_text.lower():
            skills.append(skill)
    reader_payload = ReaderPayload(skills=skills).model_dump()
    reader_id = str(uuid.uuid4())
    with engine.begin() as conn:
        conn.execute(text("UPDATE documents SET status='analysed' WHERE id=:id"), {"id": document_id})
        conn.execute(text("""INSERT INTO reader_results
            (id,document_id,payload,validation_status,created_at)
            VALUES (:id,:document,:payload,'valid',:now)"""), {
                "id": reader_id, "document": document_id,
                "payload": json.dumps(reader_payload), "now": utcnow(),
        })

    proposal_payload = {"candidate_skills": skills, "finding_label": overall}
    action_hash = hashlib.sha256(json.dumps(proposal_payload, sort_keys=True).encode()).hexdigest()
    proposal_id = str(uuid.uuid4())
    action_type = "REQUEST_HUMAN_REVIEW" if overall != "SAFE" else "PREPARE_REVIEW_SUMMARY"
    policy_status = "requires_review" if overall != "SAFE" else "allowed"
    with engine.begin() as conn:
        conn.execute(text("""INSERT INTO action_proposals
            (id,document_id,application_id,action_type,payload,action_hash,policy_status,
             expires_at,status,created_at)
            VALUES (:id,:document,:app,:type,:payload,:hash,:policy,:expires,'pending',:now)"""), {
                "id": proposal_id, "document": document_id, "app": doc["application_id"],
                "type": action_type, "payload": json.dumps(proposal_payload),
                "hash": action_hash, "policy": policy_status,
                "expires": (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat(),
                "now": utcnow(),
        })
    audit(user["id"], "document.analysed", "document", document_id,
          {"overall": overall, "proposal_id": proposal_id})
    return {
        "document_id": document_id, "overall": overall, "findings": findings,
        "reader": reader_payload, "proposal": {
            "id": proposal_id, "action_type": action_type,
            "payload": proposal_payload, "policy_status": policy_status,
        },
    }


@app.get("/api/documents/{document_id}/analysis")
def document_analysis(document_id: str):
    with engine.connect() as conn:
        findings = conn.execute(text("SELECT * FROM security_findings WHERE document_id=:id"), {"id": document_id}).mappings().all()
        reader = conn.execute(text("SELECT * FROM reader_results WHERE document_id=:id"), {"id": document_id}).mappings().first()
        proposal = conn.execute(text("SELECT * FROM action_proposals WHERE document_id=:id"), {"id": document_id}).mappings().first()
    return {
        "findings": [dict(r) for r in findings],
        "reader": json.loads(reader["payload"]) if reader else None,
        "proposal": dict(proposal) if proposal else None,
    }


@app.get("/api/approvals")
def list_approvals():
    with engine.connect() as conn:
        rows = conn.execute(text("""SELECT p.*, d.filename
            FROM action_proposals p LEFT JOIN documents d ON d.id=p.document_id
            ORDER BY p.created_at DESC""")).mappings().all()
    return [dict(r) for r in rows]


class ApprovalRequest(BaseModel):
    decision: str
    comments: str = ""


@app.post("/api/approvals/{proposal_id}/{decision}")
def decide_approval(proposal_id: str, decision: str, payload: ApprovalRequest | None = None):
    if decision not in ("approve", "reject"):
        raise HTTPException(400, "Decision must be approve or reject")
    user = current_user()
    with engine.connect() as conn:
        proposal = conn.execute(text("SELECT * FROM action_proposals WHERE id=:id"), {"id": proposal_id}).mappings().first()
    if not proposal:
        raise HTTPException(404, "Proposal not found")
    if proposal["status"] != "pending":
        raise HTTPException(409, "Proposal is no longer pending")
    if datetime.fromisoformat(proposal["expires_at"]) < datetime.now(timezone.utc):
        raise HTTPException(409, "Proposal has expired")

    approval_id = str(uuid.uuid4())
    with engine.begin() as conn:
        conn.execute(text("""INSERT INTO approvals
            (id,proposal_id,approver_id,decision,action_hash,decided_at)
            VALUES (:id,:proposal,:approver,:decision,:hash,:now)"""), {
                "id": approval_id, "proposal": proposal_id, "approver": user["id"],
                "decision": decision, "hash": proposal["action_hash"], "now": utcnow(),
        })
        conn.execute(text("UPDATE action_proposals SET status=:status WHERE id=:id"), {
            "status": "approved" if decision == "approve" else "rejected", "id": proposal_id,
        })
    audit(user["id"], f"proposal.{decision}d", "action_proposal", proposal_id,
          {"action_hash": proposal["action_hash"], "comments": payload.comments if payload else ""})
    return {"id": approval_id, "status": "approved" if decision == "approve" else "rejected"}


@app.get("/api/audit-events")
def audit_events():
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT * FROM audit_events ORDER BY created_at DESC LIMIT 200")).mappings().all()
    return [dict(r) for r in rows]
