import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
import app.main as main


@pytest.fixture()
def api_context(tmp_path, monkeypatch):
    test_engine = create_engine(
        f"sqlite:///{tmp_path / 'test_api.db'}",
        connect_args={"check_same_thread": False},
    )
    monkeypatch.setattr(main, "engine", test_engine)
    monkeypatch.setattr(main, "DEMO_MODE", True)
    with main._monitoring_rate_lock:
        main._monitoring_rate_buckets.clear()
    with main._auth_rate_lock:
        main._auth_rate_buckets.clear()
    main.init_db()
    with TestClient(main.app) as client:
        response = client.post("/api/auth/login", json={
            "email": "admin@recruittrack.local",
            "password": "admin123",
        })
        client.headers.update({"Authorization": f"Bearer {response.json()['access_token']}"})
        yield client, test_engine
    test_engine.dispose()


def test_health(api_context):
    client, _ = api_context
    assert client.get("/api/health").json() == {"status": "ok"}


def test_login(api_context):
    client, _ = api_context
    response = client.post("/api/auth/login", json={
        "email": "admin@recruittrack.local",
        "password": "admin123",
    })
    assert response.status_code == 200
    assert "access_token" in response.json()


def test_api_requires_authentication(api_context):
    client, _ = api_context
    client.headers.pop("Authorization", None)
    assert client.get("/api/dashboard/summary").status_code == 401
    assert client.get("/api/oauth/gmail/start").status_code == 401
    assert client.get("/api/monitoring").status_code == 401


def test_cors_preflight_for_authenticated_api_does_not_require_authentication(api_context):
    client, _ = api_context
    client.headers.pop("Authorization", None)
    response = client.options(
        "/api/dashboard/summary",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"


def test_auditor_token_is_read_only(api_context):
    client, test_engine = api_context
    with test_engine.begin() as conn:
        conn.execute(text("UPDATE users SET role='auditor' WHERE email='admin@recruittrack.local'"))
    login = client.post("/api/auth/login", json={
        "email": "admin@recruittrack.local",
        "password": "admin123",
    })
    client.headers.update({
        "Authorization": f"Bearer {login.json()['access_token']}",
    })
    assert client.get("/api/dashboard/summary").status_code == 200
    assert client.post("/api/jobs", json={"title": "Forbidden edit"}).status_code == 403
    event = client.post("/api/monitoring/events", json={
        "session_id": str(uuid.uuid4()),
        "event_type": "session_started",
        "route": "/app/dashboard",
    })
    assert event.status_code == 200
    issue = client.post("/api/monitoring/issues", json={
        "title": "Auditor report",
        "description": "Something looked off",
        "route": "/app/dashboard",
    })
    assert issue.status_code == 200
    assert client.delete(f"/api/monitoring/issues/{issue.json()['id']}").status_code == 403


def test_dashboard_is_working(api_context):
    client, test_engine = api_context
    response = client.get("/api/dashboard/summary")
    assert response.status_code == 200
    assert set(response.json()) == {
        "jobs", "applicants", "pendingApprovals", "documentsScanned",
        "queuedMail", "pendingEmailDrafts",
    }
    with test_engine.connect() as conn:
        expected = conn.execute(
            text("SELECT COUNT(*) FROM documents WHERE status='analysed'")
        ).scalar()
    assert response.json()["documentsScanned"] == expected


def test_monitoring_events_redact_sensitive_text_and_query_parameters(api_context):
    client, _ = api_context
    session_id = str(uuid.uuid4())
    response = client.post("/api/monitoring/events", json={
        "session_id": session_id,
        "event_type": "api_error",
        "route": f"/app/applicants/{uuid.uuid4()}?search=private",
        "summary": (
            'Failed for person@example.com with Bearer secret-value; '
            'password="my secret phrase"; Basic dXNlcjpwYXNz; '
            'postgresql://alice:hunter2@db.internal/app; sk-1234567890abcdef123456'
        ),
    })
    assert response.status_code == 200

    history = client.get("/api/monitoring").json()
    event = next(item for item in history["events"] if item["id"] == response.json()["id"])
    assert event["session_id"] == session_id
    assert event["route"] == "/app/applicants/:id"
    assert "private" not in event["route"]
    for leaked in ("person@example.com", "secret-value", "my secret phrase", "dXNlcjpwYXNz", "hunter2", "sk-1234567890abcdef123456"):
        assert leaked not in event["summary"]
    assert "[email]" in event["summary"]
    assert "Bearer [redacted]" in event["summary"]
    assert "Basic [redacted]" in event["summary"]
    assert "password=[redacted]" in event["summary"]


def test_monitoring_issues_are_visible_and_redact_secrets(api_context):
    client, _ = api_context
    response = client.post("/api/monitoring/issues", json={
        "title": "Broken sign-in",
        "description": "Contact person@example.com; API_KEY=secret-value",
        "route": "/app/login?returnTo=private",
    })
    assert response.status_code == 200
    issue_id = response.json()["id"]

    history = client.get("/api/monitoring").json()
    issue = next(item for item in history["issues"] if item["id"] == issue_id)
    assert issue["status"] == "open"
    assert issue["route"] == "/app/login"
    assert issue["reporter"] == "HR Administrator"
    assert "person@example.com" not in issue["description"]
    assert "secret-value" not in issue["description"]
    assert "[redacted]" in issue["description"]
    assert history["retention_days"] == 30

    deleted = client.delete(f"/api/monitoring/issues/{issue_id}")
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True


def test_monitoring_validation_and_route_sanitization(api_context):
    client, _ = api_context
    assert client.post("/api/monitoring/issues", json={
        "title": "   ",
        "description": "Valid description",
    }).status_code == 422
    assert client.post("/api/monitoring/events", json={
        "session_id": "not-a-uuid",
        "event_type": "page_view",
    }).status_code == 422
    assert client.post("/api/monitoring/events", json={
        "session_id": str(uuid.uuid4()),
        "event_type": "invalid_event",
    }).status_code == 422
    assert client.get("/api/monitoring?limit=0").status_code == 422
    assert client.get("/api/monitoring?limit=501").status_code == 422

    assert main.sanitize_monitoring_route("//evil.example/path") == "/"
    assert main.sanitize_monitoring_route("/app/jobs/42") == "/app/jobs/:id"
    assert main.sanitize_monitoring_route("/app/users/alice%40example.com") == "/app/users/:email"


def test_monitoring_history_filters_records_older_than_retention(api_context):
    client, test_engine = api_context
    old_timestamp = (
        datetime.now(timezone.utc) - timedelta(days=31)
    ).isoformat()
    session_id = str(uuid.uuid4())
    with test_engine.begin() as conn:
        conn.execute(text("""
            INSERT INTO monitoring_events
                (id, session_id, actor_id, event_type, route, summary, created_at)
            VALUES ('expired-event', :session, 'user-1', 'page_view', '/app', NULL, :created)
        """), {"session": session_id, "created": old_timestamp})
        conn.execute(text("""
            INSERT INTO monitoring_issues
                (id, session_id, reporter_id, title, description, route, status, created_at)
            VALUES ('expired-issue', :session, 'user-1', 'Old issue', 'Details', '/app',
                'open', :created)
        """), {"session": session_id, "created": old_timestamp})

    history = client.get("/api/monitoring").json()
    assert "expired-event" not in {event["id"] for event in history["events"]}
    assert "expired-issue" not in {issue["id"] for issue in history["issues"]}


def test_create_applicant_rejects_missing_job(api_context):
    client, _ = api_context
    response = client.post("/api/applicants", json={
        "name": "Ada Lovelace",
        "email": "ada@example.test",
        "job_id": "nonexistent-job-id",
    })
    assert response.status_code == 404
