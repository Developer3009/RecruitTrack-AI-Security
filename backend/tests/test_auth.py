from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

from app import main


@pytest.fixture(autouse=True)
def clear_auth_rate_buckets():
    with main._auth_rate_lock:
        main._auth_rate_buckets.clear()


def test_non_demo_workspace_can_bootstrap_one_admin(tmp_path, monkeypatch):
    test_engine = create_engine(
        f"sqlite:///{tmp_path / 'bootstrap.db'}",
        connect_args={"check_same_thread": False},
    )
    monkeypatch.setattr(main, "engine", test_engine)
    monkeypatch.setattr(main, "DEMO_MODE", False)
    monkeypatch.setattr(main, "GOOGLE_PUBLIC_SIGNUP_ENABLED", False)
    monkeypatch.setenv("BOOTSTRAP_TOKEN", "test-bootstrap-token-with-enough-entropy")
    monkeypatch.delenv("BOOTSTRAP_ADMIN_EMAIL", raising=False)
    monkeypatch.delenv("BOOTSTRAP_ADMIN_PASSWORD", raising=False)
    monkeypatch.delenv("GOOGLE_CLIENT_ID", raising=False)
    monkeypatch.delenv("GOOGLE_CLIENT_SECRET", raising=False)
    main.init_db()

    with TestClient(main.app) as client:
        assert client.get("/api/auth/bootstrap/status").json() == {
            "setup_required": True,
            "bootstrap_enabled": True,
            "google_login_enabled": False,
            "google_signup_enabled": False,
            "public_google_signup_enabled": False,
        }
        rejected = client.post("/api/auth/bootstrap", json={
            "email": "admin@example.test",
            "password": "test-password-is-long-enough",
            "display_name": "Synthetic Admin",
            "bootstrap_token": "wrong-token-which-is-long",
        })
        assert rejected.status_code == 403

        created = client.post("/api/auth/bootstrap", json={
            "email": "admin@example.test",
            "password": "test-password-is-long-enough",
            "display_name": "Synthetic Admin",
            "bootstrap_token": "test-bootstrap-token-with-enough-entropy",
        })
        assert created.status_code == 200
        assert created.json()["user"]["role"] == "admin"
        login = client.post("/api/auth/login", json={
            "email": "ADMIN@example.test",
            "password": "test-password-is-long-enough",
        })
        assert login.status_code == 200
        assert client.post("/api/auth/bootstrap", json={
            "email": "second@example.test",
            "password": "another-long-password",
            "display_name": "Second Admin",
            "bootstrap_token": "test-bootstrap-token-with-enough-entropy",
        }).status_code == 409
        client.headers.update({
            "Authorization": f"Bearer {created.json()['access_token']}",
        })
        assert client.get("/api/auth/me").json()["email"] == "admin@example.test"

    test_engine.dispose()


def test_google_sign_in_uses_one_time_state_and_login_code(tmp_path, monkeypatch):
    test_engine = create_engine(
        f"sqlite:///{tmp_path / 'google-login.db'}",
        connect_args={"check_same_thread": False},
    )
    monkeypatch.setattr(main, "engine", test_engine)
    monkeypatch.setattr(main, "DEMO_MODE", False)
    monkeypatch.setattr(main, "GOOGLE_PUBLIC_SIGNUP_ENABLED", False)
    monkeypatch.setattr(main, "FRONTEND_URL", "http://localhost:5173")
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "client-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "client-secret")
    monkeypatch.setenv("BOOTSTRAP_TOKEN", "test-bootstrap-token-with-enough-entropy")
    monkeypatch.setenv(
        "GOOGLE_LOGIN_REDIRECT_URI",
        "http://localhost:8000/api/auth/google/callback",
    )
    main.init_db()

    with TestClient(main.app, follow_redirects=False) as client:
        setup = client.post("/api/auth/bootstrap", json={
            "email": "admin@example.test",
            "password": "test-password-is-long-enough",
            "display_name": "Synthetic Admin",
            "bootstrap_token": "test-bootstrap-token-with-enough-entropy",
        })
        assert setup.status_code == 200
        monkeypatch.setattr(main, "exchange_google_login_code", lambda code, redirect: {
            "subject": "google-subject",
            "email": "ADMIN@example.test",
            "email_verified": True,
            "name": "Synthetic Admin",
        })

        started = client.get("/api/auth/google/start")
        assert started.status_code == 302
        authorization = urlparse(started.headers["location"])
        assert authorization.hostname == "accounts.google.com"
        query = parse_qs(authorization.query)
        assert query["scope"] == ["openid email profile"]
        assert query["redirect_uri"] == ["http://localhost:8000/api/auth/google/callback"]
        state = query["state"][0]

        callback = client.get(
            "/api/auth/google/callback",
            params={"code": "provider-code", "state": state},
        )
        assert callback.status_code == 303
        assert callback.headers["location"] == "http://localhost:5173/auth/google/callback"
        assert client.post("/api/auth/google/exchange").status_code == 403
        exchanged = client.post(
            "/api/auth/google/exchange",
            headers={"Origin": "http://localhost:5173"},
        )
        assert exchanged.status_code == 200
        assert exchanged.json()["user"]["email"] == "admin@example.test"
        assert client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {exchanged.json()['access_token']}"},
        ).json()["email"] == "admin@example.test"
        assert client.post(
            "/api/auth/google/exchange",
            headers={"Origin": "http://localhost:5173"},
        ).status_code == 400
        replayed_callback = client.get(
            "/api/auth/google/callback",
            params={"code": "provider-code", "state": state},
        )
        assert "error=google_invalid_state" in replayed_callback.headers["location"]

    test_engine.dispose()


def test_google_sign_in_does_not_create_unknown_accounts(tmp_path, monkeypatch):
    test_engine = create_engine(
        f"sqlite:///{tmp_path / 'google-unregistered.db'}",
        connect_args={"check_same_thread": False},
    )
    monkeypatch.setattr(main, "engine", test_engine)
    monkeypatch.setattr(main, "DEMO_MODE", False)
    monkeypatch.setattr(main, "GOOGLE_PUBLIC_SIGNUP_ENABLED", False)
    monkeypatch.setattr(main, "FRONTEND_URL", "http://localhost:5173")
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "client-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "client-secret")
    monkeypatch.setenv("BOOTSTRAP_TOKEN", "test-bootstrap-token-with-enough-entropy")
    monkeypatch.setenv(
        "GOOGLE_LOGIN_REDIRECT_URI",
        "http://localhost:8000/api/auth/google/callback",
    )
    main.init_db()

    with TestClient(main.app, follow_redirects=False) as client:
        monkeypatch.setattr(main, "exchange_google_login_code", lambda code, redirect: {
            "subject": "google-subject",
            "email": "unknown@example.test",
            "email_verified": True,
            "name": "Unregistered User",
        })
        started = client.get("/api/auth/google/start")
        state = parse_qs(urlparse(started.headers["location"]).query)["state"][0]
        callback = client.get(
            "/api/auth/google/callback",
            params={"code": "provider-code", "state": state},
        )

        assert callback.status_code == 303
        assert "error=google_account_not_registered" in callback.headers["location"]
        assert client.get("/api/auth/bootstrap/status").json()["setup_required"]

    test_engine.dispose()


def test_google_signup_creates_only_the_first_admin(tmp_path, monkeypatch):
    test_engine = create_engine(
        f"sqlite:///{tmp_path / 'google-signup.db'}",
        connect_args={"check_same_thread": False},
    )
    monkeypatch.setattr(main, "engine", test_engine)
    monkeypatch.setattr(main, "DEMO_MODE", False)
    monkeypatch.setattr(main, "GOOGLE_PUBLIC_SIGNUP_ENABLED", False)
    monkeypatch.setattr(main, "FRONTEND_URL", "http://localhost:5173")
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "client-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "client-secret")
    monkeypatch.delenv("BOOTSTRAP_TOKEN", raising=False)
    monkeypatch.setenv(
        "GOOGLE_LOGIN_REDIRECT_URI",
        "http://localhost:8000/api/auth/google/callback",
    )
    main.init_db()

    with TestClient(main.app, follow_redirects=False) as client:
        assert client.get("/api/auth/bootstrap/status").json() == {
            "setup_required": True,
            "bootstrap_enabled": False,
            "google_login_enabled": True,
            "google_signup_enabled": True,
            "public_google_signup_enabled": False,
        }
        monkeypatch.setattr(main, "exchange_google_login_code", lambda code, redirect: {
            "subject": "google-subject",
            "email": "ADMIN@example.test",
            "email_verified": True,
            "name": "Synthetic Admin",
        })

        started = client.get("/api/auth/google/start", params={"intent": "signup"})
        assert started.status_code == 302
        authorization = urlparse(started.headers["location"])
        assert authorization.hostname == "accounts.google.com"
        query = parse_qs(authorization.query)
        state = query["state"][0]

        callback = client.get(
            "/api/auth/google/callback",
            params={"code": "provider-code", "state": state},
        )
        assert callback.status_code == 303
        exchanged = client.post(
            "/api/auth/google/exchange",
            headers={"Origin": "http://localhost:5173"},
        )
        assert exchanged.status_code == 200
        assert exchanged.json()["user"]["email"] == "admin@example.test"
        assert exchanged.json()["user"]["role"] == "admin"
        assert client.get("/api/auth/bootstrap/status").json()["google_signup_enabled"] is False
        assert client.get(
            "/api/auth/google/start",
            params={"intent": "signup"},
        ).status_code == 409

        with test_engine.connect() as conn:
            assert conn.execute(
                main.text("SELECT COUNT(*) FROM users WHERE role='admin'")
            ).scalar_one() == 1
            assert conn.execute(
                main.text("SELECT COUNT(*) FROM audit_events WHERE event_type='workspace.admin.created'")
            ).scalar_one() == 1

    test_engine.dispose()


def test_configured_google_oauth_skips_bootstrap_admin_auto_seed(tmp_path, monkeypatch):
    test_engine = create_engine(
        f"sqlite:///{tmp_path / 'google-first-admin.db'}",
        connect_args={"check_same_thread": False},
    )
    monkeypatch.setattr(main, "engine", test_engine)
    monkeypatch.setattr(main, "DEMO_MODE", False)
    monkeypatch.setattr(main, "GOOGLE_PUBLIC_SIGNUP_ENABLED", False)
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "client-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "client-secret")
    monkeypatch.setenv("BOOTSTRAP_ADMIN_EMAIL", "bootstrap@example.test")
    monkeypatch.setenv("BOOTSTRAP_ADMIN_PASSWORD", "bootstrap-password-with-enough-length")
    monkeypatch.delenv("BOOTSTRAP_TOKEN", raising=False)
    main.init_db()

    with test_engine.connect() as conn:
        assert conn.execute(main.text("SELECT COUNT(*) FROM users")).scalar_one() == 0

    with TestClient(main.app) as client:
        assert client.get("/api/auth/bootstrap/status").json() == {
            "setup_required": True,
            "bootstrap_enabled": False,
            "google_login_enabled": True,
            "google_signup_enabled": True,
            "public_google_signup_enabled": False,
        }

    test_engine.dispose()


def test_public_google_signup_allows_new_users_and_preserves_first_admin(tmp_path, monkeypatch):
    test_engine = create_engine(
        f"sqlite:///{tmp_path / 'google-public-signup.db'}",
        connect_args={"check_same_thread": False},
    )
    monkeypatch.setattr(main, "engine", test_engine)
    monkeypatch.setattr(main, "DEMO_MODE", False)
    monkeypatch.setattr(main, "GOOGLE_PUBLIC_SIGNUP_ENABLED", True)
    monkeypatch.setattr(main, "FRONTEND_URL", "http://localhost:5173")
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "client-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "client-secret")
    monkeypatch.setenv(
        "GOOGLE_LOGIN_REDIRECT_URI",
        "http://localhost:8000/api/auth/google/callback",
    )
    monkeypatch.delenv("BOOTSTRAP_ADMIN_EMAIL", raising=False)
    monkeypatch.delenv("BOOTSTRAP_ADMIN_PASSWORD", raising=False)
    main.init_db()
    profile = {
        "subject": "google-subject",
        "email": "first@example.test",
        "email_verified": True,
        "name": "First User",
    }
    monkeypatch.setattr(main, "exchange_google_login_code", lambda code, redirect: profile.copy())

    with TestClient(main.app, follow_redirects=False) as client:
        setup_status = client.get("/api/auth/bootstrap/status").json()
        assert setup_status["setup_required"]
        assert setup_status["google_signup_enabled"]
        assert setup_status["public_google_signup_enabled"]

        def signup(email, name):
            profile.update(email=email, name=name)
            started = client.get(
                "/api/auth/google/start",
                params={"intent": "signup"},
            )
            assert started.status_code == 302
            state = parse_qs(urlparse(started.headers["location"]).query)["state"][0]
            callback = client.get(
                "/api/auth/google/callback",
                params={"code": "provider-code", "state": state},
            )
            assert callback.status_code == 303
            exchanged = client.post(
                "/api/auth/google/exchange",
                headers={"Origin": "http://localhost:5173"},
            )
            assert exchanged.status_code == 200
            return exchanged.json()["user"]

        first_user = signup("first@example.test", "First User")
        second_user = signup("second@example.test", "Second User")
        repeat_admin = signup("first@example.test", "First User")
        assert first_user["role"] == "admin"
        assert second_user["role"] == "recruiter"
        assert repeat_admin["role"] == "admin"
        assert client.get("/api/auth/bootstrap/status").json()["google_signup_enabled"]

        with test_engine.connect() as conn:
            assert conn.execute(
                main.text("SELECT COUNT(*) FROM users WHERE role='admin'")
            ).scalar_one() == 1
            assert conn.execute(
                main.text("SELECT COUNT(*) FROM users WHERE role='recruiter'")
            ).scalar_one() == 1

    test_engine.dispose()
