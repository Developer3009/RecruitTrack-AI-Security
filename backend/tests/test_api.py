from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health():
    assert client.get("/api/health").json() == {"status": "ok"}


def test_login():
    response = client.post("/api/auth/login", json={
        "email": "admin@recruittrack.local",
        "password": "admin123",
    })
    assert response.status_code == 200
    assert "access_token" in response.json()


def test_dashboard_is_working():
    response = client.get("/api/dashboard/summary")
    assert response.status_code == 200
    assert set(response.json()) == {"jobs", "applicants", "pendingApprovals", "documentsScanned"}
