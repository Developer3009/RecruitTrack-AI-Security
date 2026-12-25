import base64
import time
from urllib.parse import parse_qs, urlparse

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from app import main, mail_sync
from app.detector import KeywordDetector
from app.ingestion import MAX_DOCUMENT_BYTES


@pytest.fixture
def mailbox_client(tmp_path, monkeypatch):
    test_engine = create_engine(
        f"sqlite:///{tmp_path / 'mailbox.db'}",
        connect_args={"check_same_thread": False},
    )
    upload_dir = tmp_path / "private_uploads"
    upload_dir.mkdir()
    encryption_key = Fernet.generate_key().decode()
    monkeypatch.setattr(main, "engine", test_engine)
    monkeypatch.setattr(main, "UPLOAD_DIR", upload_dir)
    monkeypatch.setattr(main, "DEMO_MODE", True)
    monkeypatch.setattr(main, "READER_BACKEND", "deterministic")
    monkeypatch.setattr(main, "get_detector", KeywordDetector)
    monkeypatch.setenv("MAIL_TOKEN_ENCRYPTION_KEY", encryption_key)
    with main._auth_rate_lock:
        main._auth_rate_buckets.clear()
    main.init_db()
    with TestClient(main.app) as test_client:
        login = test_client.post("/api/auth/login", json={
            "email": "admin@recruittrack.local",
            "password": "admin123",
        })
        assert login.status_code == 200
        test_client.headers.update({
            "Authorization": f"Bearer {login.json()['access_token']}",
        })
        yield test_client, test_engine, upload_dir, encryption_key
    test_engine.dispose()


def connect_test_mailbox(engine, encryption_key, expires_in=3600):
    mail_sync.save_gmail_account(
        engine,
        encryption_key,
        {
            "access_token": "old-access-token",
            "refresh_token": "private-refresh-token",
            "expires_in": expires_in,
        },
        "recruiter@example.test",
    )


def test_gmail_oauth_persists_only_encrypted_tokens(mailbox_client, monkeypatch):
    client, engine, _, _ = mailbox_client
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "test-client")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "test-secret")
    monkeypatch.setattr(
        main,
        "exchange_gmail_code",
        lambda code, redirect: {
            "access_token": "private-access-token",
            "refresh_token": "private-refresh-token",
            "expires_in": 3600,
            "token_type": "Bearer",
        },
    )
    monkeypatch.setattr(main, "gmail_user_profile", lambda token: {
        "email": "recruiter@example.test",
        "email_verified": True,
    })
    revoked = []
    monkeypatch.setattr(mail_sync, "revoke_google_token", revoked.append)

    start = client.post("/api/oauth/gmail/start")
    assert start.status_code == 200
    scope = parse_qs(urlparse(start.json()["authorization_url"]).query)["scope"][0]
    assert "gmail.readonly" in scope

    callback = client.get("/api/oauth/gmail/callback", params={
        "code": "authorization-code",
        "state": start.json()["state"],
    }, follow_redirects=False)

    assert callback.status_code == 303
    assert callback.headers["location"] == f"{main.FRONTEND_URL}/app/email-security"
    cleared_cookie = callback.headers["set-cookie"].lower()
    assert "mailbox_oauth_state_gmail" in cleared_cookie
    assert "max-age=0" in cleared_cookie
    with engine.connect() as conn:
        encrypted_tokens = conn.execute(text(
            "SELECT encrypted_tokens FROM mailbox_credentials WHERE provider='gmail'"
        )).scalar_one()
    assert "private-access-token" not in encrypted_tokens
    assert "private-refresh-token" not in encrypted_tokens
    status = client.get("/api/mailbox/status").json()
    assert status["connected"] is True
    assert status["account_email"] == "recruiter@example.test"
    assert "encrypted_tokens" not in status
    disconnected = client.delete("/api/mailbox/gmail")
    assert disconnected.status_code == 200
    assert revoked == ["private-refresh-token"]
    assert client.get("/api/mailbox/status").json()["connected"] is False


def test_manual_sync_deduplicates_and_requires_manual_assignment(mailbox_client, monkeypatch):
    client, engine, upload_dir, encryption_key = mailbox_client
    connect_test_mailbox(engine, encryption_key, expires_in=0)
    content = b"Python engineer with FastAPI experience."
    attachment_data = base64.urlsafe_b64encode(content).decode().rstrip("=")
    seen_tokens = []
    seen_queries = []

    monkeypatch.setattr(mail_sync, "refresh_gmail_access_token", lambda token: {
        "access_token": "refreshed-access-token",
        "expires_in": 3600,
    })

    def list_messages(access_token, query, page_token=None):
        seen_tokens.append(access_token)
        seen_queries.append(query)
        return {"messages": [{"id": "gmail-message-1"}]}

    monkeypatch.setattr(mail_sync, "gmail_list_messages", list_messages)
    monkeypatch.setattr(mail_sync, "gmail_get_message", lambda access_token, message_id: {
        "internalDate": str(int(time.time() * 1000)),
        "payload": {
            "headers": [
                {"name": "From", "value": "Candidate <candidate@example.test>"},
                {"name": "Subject", "value": "Resume application"},
            ],
            "parts": [{
                "partId": "1",
                "filename": "../../resume.txt",
                "mimeType": "text/plain",
                "body": {"attachmentId": "attachment-1", "size": len(content)},
            }],
        },
    })
    monkeypatch.setattr(mail_sync, "gmail_get_attachment", lambda *args: {
        "data": attachment_data,
    })

    first_sync = client.post("/api/mailbox/gmail/sync")
    second_sync = client.post("/api/mailbox/gmail/sync")
    assert first_sync.status_code == 200
    assert first_sync.json()["attachments_queued"] == 1
    assert first_sync.json()["attachments_skipped"] == 0
    assert second_sync.status_code == 200
    assert second_sync.json()["attachments_queued"] == 0
    assert seen_tokens == ["refreshed-access-token", "refreshed-access-token"]
    assert "in:inbox after:" in seen_queries[0]
    assert "has:attachment" not in seen_queries[0]

    queue = client.get("/api/mailbox/review-queue")
    assert queue.status_code == 200
    assert len(queue.json()) == 1
    queued_resume = queue.json()[0]
    assert queued_resume["filename"] == "resume.txt"
    assert queued_resume["sender"] == "Candidate <candidate@example.test>"

    job = client.post("/api/jobs", json={"title": "Synthetic role"})
    applicant = client.post("/api/applicants", json={
        "name": "Synthetic Candidate",
        "email": "candidate@example.test",
        "job_id": job.json()["id"],
    })
    application_id = applicant.json()["application_id"]
    assignment = client.post(
        f"/api/mailbox/review-queue/{queued_resume['id']}/assign",
        json={"application_id": application_id},
    )
    assert assignment.status_code == 200
    assert client.get("/api/mailbox/review-queue").json() == []
    assert (upload_dir / "resume.txt").exists() is False
    with engine.connect() as conn:
        storage_key = conn.execute(text(
            "SELECT storage_key FROM documents WHERE id=:id"
        ), {"id": assignment.json()["document_id"]}).scalar_one()
    assert main.decrypt_file_content(
        (upload_dir / storage_key).read_bytes()
    ) == content

    analysis = client.post(f"/api/documents/{assignment.json()['document_id']}/analyse")
    assert analysis.status_code == 200
    assert analysis.json()["overall"] == "SAFE"


def test_agent_processes_matched_resume_and_records_checkpoint(mailbox_client, monkeypatch):
    client, engine, _, encryption_key = mailbox_client
    connect_test_mailbox(engine, encryption_key)
    job = client.post("/api/jobs", json={
        "title": "AI Engineer",
        "required_skills": ["Python"],
    }).json()
    content = b"Python engineer with FastAPI experience."
    attachment_data = base64.urlsafe_b64encode(content).decode().rstrip("=")
    now_ms = str(int(time.time() * 1000))

    monkeypatch.setattr(mail_sync, "gmail_list_messages", lambda *args: {
        "messages": [{"id": "agent-message"}],
    })
    monkeypatch.setattr(mail_sync, "gmail_get_message", lambda *args: {
        "internalDate": now_ms,
        "payload": {
            "headers": [
                {"name": "From", "value": "Agent Candidate <agent@example.test>"},
                {"name": "Subject", "value": "Application for AI Engineer"},
            ],
            "parts": [
                {
                    "mimeType": "text/plain",
                    "body": {
                        "data": base64.urlsafe_b64encode(
                            b"I am applying for AI Engineer."
                        ).decode().rstrip("="),
                    },
                },
                {
                    "partId": "attachment",
                    "filename": "resume.txt",
                    "mimeType": "text/plain",
                    "body": {
                        "attachmentId": "attachment",
                        "size": len(content),
                    },
                },
            ],
        },
    })
    monkeypatch.setattr(
        mail_sync,
        "gmail_get_attachment",
        lambda *args: {"data": attachment_data},
    )

    synced = client.post("/api/mailbox/gmail/sync")
    assert synced.status_code == 200
    assert synced.json()["applications_created"] == 0
    assert synced.json()["attachments_queued"] == 1

    with engine.connect() as conn:
        email_id = conn.execute(text(
            "SELECT id FROM job_application_emails WHERE provider_message_id='agent-message'"
        )).scalar_one()
    confirmed = client.post(
        f"/api/job-application-emails/{email_id}/confirm",
        json={"job_id": job["id"]},
    )
    assert confirmed.status_code == 200

    processed = client.post("/api/mailbox/agent/process")
    assert processed.status_code == 200
    assert processed.json()["processed"] == 1
    analysis = processed.json()["runs"][0]["results"]["analyse_document"]
    assert analysis["overall"] == "SAFE"
    assert analysis["reader"]["skills"] == ["Python", "FastAPI"]
    assert analysis["reader"]["evidence"][0]["page"] == 1

    with engine.connect() as conn:
        checkpoint = conn.execute(text(
            "SELECT state,completed_tools FROM agent_checkpoints"
        )).mappings().first()
        profile = conn.execute(text(
            "SELECT extracted_profile FROM applications WHERE job_id=:job"
        ), {"job": job["id"]}).scalar_one()
    assert checkpoint["state"] == "completed"
    assert checkpoint["completed_tools"] == '["assign_resume", "analyse_document"]'
    assert '"skills": ["Python", "FastAPI"]' in profile

    runs = client.get("/api/agent/runs")
    assert runs.status_code == 200
    assert runs.json()[0]["state"] == "completed"
    assert {trace["tool_name"] for trace in runs.json()[0]["trace"]} == {
        "assign_resume",
        "analyse_document",
    }


def test_sync_suggests_roles_and_requires_confirmation(mailbox_client, monkeypatch):
    client, engine, _, encryption_key = mailbox_client
    connect_test_mailbox(engine, encryption_key)
    job = client.post("/api/jobs", json={
        "title": "AI Engineer",
        "required_skills": ["RAG", "LLM"],
    }).json()
    now_ms = str(int(time.time() * 1000))

    def encoded_body(value):
        return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")

    messages = {
        "matched-message": {
            "id": "matched-message",
            "internalDate": now_ms,
            "snippet": "Application for the AI Engineer role",
            "payload": {
                "mimeType": "multipart/alternative",
                "headers": [
                    {"name": "From", "value": "Dev Joshi <dev@example.test>"},
                    {"name": "Subject", "value": "Application for AI Engineer"},
                ],
                "parts": [{
                    "mimeType": "text/plain",
                    "body": {"data": encoded_body("I am applying for AI Engineer with RAG and LLM experience.")},
                }],
            },
        },
        "unmatched-message": {
            "id": "unmatched-message",
            "internalDate": now_ms,
            "snippet": "Please consider my application",
            "payload": {
                "headers": [
                    {"name": "From", "value": "Taylor Candidate <taylor@example.test>"},
                    {"name": "Subject", "value": "Application for a different position"},
                ],
                "parts": [{
                    "mimeType": "text/plain",
                    "body": {"data": encoded_body("Please consider my application for another position.")},
                }],
            },
        },
        "ignored-message": {
            "id": "ignored-message",
            "internalDate": now_ms,
            "snippet": "Application update",
            "payload": {
                "headers": [
                    {"name": "From", "value": "Noise Sender <noise@example.test>"},
                    {"name": "Subject", "value": "Application update"},
                ],
            },
        },
    }
    monkeypatch.setattr(mail_sync, "gmail_list_messages", lambda *args: {
        "messages": [{"id": message_id} for message_id in messages],
    })
    monkeypatch.setattr(
        mail_sync,
        "gmail_get_message",
        lambda access_token, message_id: messages[message_id],
    )

    synced = client.post("/api/mailbox/gmail/sync")
    assert synced.status_code == 200
    assert synced.json()["messages_scanned"] == 3
    assert synced.json()["application_emails_found"] == 3
    assert synced.json()["job_matches_suggested"] == 1
    assert synced.json()["application_emails_auto_confirmed"] == 0
    assert synced.json()["applicants_created"] == 0
    assert synced.json()["applications_created"] == 0

    pending = client.get("/api/job-application-emails").json()
    by_subject = {email["subject"]: email for email in pending}
    unmatched = by_subject["Application for a different position"]
    ignored = by_subject["Application update"]
    assert unmatched["suggested_job_id"] is None

    with engine.connect() as conn:
        matched = conn.execute(text("""SELECT id,status,application_id
            FROM job_application_emails
            WHERE subject='Application for AI Engineer'""")
        ).mappings().first()
    assert matched["status"] == "suggested"
    assert matched["application_id"] is None

    confirmed = client.post(
        f"/api/job-application-emails/{matched['id']}/confirm",
        json={"job_id": job["id"]},
    )
    assert confirmed.status_code == 200

    repeated = client.post(
        f"/api/job-application-emails/{matched['id']}/confirm",
        json={"job_id": job["id"]},
    )
    assert repeated.status_code == 200
    assert repeated.json()["already_confirmed"] is True
    manual_match = client.post(
        f"/api/job-application-emails/{unmatched['id']}/confirm",
        json={"job_id": job["id"]},
    )
    assert manual_match.status_code == 200
    dismissed = client.post(f"/api/job-application-emails/{ignored['id']}/ignore")
    assert dismissed.status_code == 200

    with engine.connect() as conn:
        assert conn.execute(text("SELECT COUNT(*) FROM applicants")).scalar_one() == 2
        assert conn.execute(text("SELECT COUNT(*) FROM applications")).scalar_one() == 2
        assert conn.execute(text("SELECT COUNT(*) FROM mailbox_message_scans")).scalar_one() == 3
    assert client.get("/api/job-application-emails").json() == []


def test_sync_skips_unsupported_and_oversized_attachments(mailbox_client, monkeypatch):
    client, engine, _, encryption_key = mailbox_client
    connect_test_mailbox(engine, encryption_key)
    monkeypatch.setattr(mail_sync, "gmail_list_messages", lambda *args: {
        "messages": [{"id": "gmail-message-skips"}],
    })
    monkeypatch.setattr(mail_sync, "gmail_get_message", lambda *args: {
        "payload": {
            "parts": [
                {
                    "filename": "notes.exe",
                    "body": {"attachmentId": "unsupported", "size": 1},
                },
                {
                    "filename": "large.pdf",
                    "body": {"attachmentId": "too-large", "size": MAX_DOCUMENT_BYTES + 1},
                },
            ],
        },
    })
    monkeypatch.setattr(
        mail_sync,
        "gmail_get_attachment",
        lambda *args: pytest.fail("Oversized files must not be downloaded"),
    )

    response = client.post("/api/mailbox/gmail/sync")

    assert response.status_code == 200
    assert response.json()["attachments_queued"] == 0
    assert response.json()["attachments_skipped"] == 2
    assert client.get("/api/mailbox/review-queue").json() == []
