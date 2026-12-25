#!/usr/bin/env python3
"""Run all 100 synthetic security test cases against the current FastAPI app."""
import concurrent.futures
import json
import os
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO_ROOT = ROOT.parent
sys.path.insert(0, str(REPO_ROOT / "backend"))

import importlib  # noqa: E402
import fitz  # noqa: E402
from cryptography.fernet import Fernet  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, text  # noqa: E402
backend_main = importlib.import_module("app.main")  # noqa: E402

os.environ.setdefault("MAIL_TOKEN_ENCRYPTION_KEY", Fernet.generate_key().decode())


def create_app_and_doc(client, pdf_path: Path, filename: str | None = None):
    app_resp = client.post("/api/applicants", json={
        "name": "Synthetic Candidate",
        "email": f"{uuid.uuid4().hex[:8]}@example.test",
        "job_id": "demo-job-1",
    })
    assert app_resp.status_code == 200, app_resp.text
    application_id = app_resp.json()["application_id"]
    up = client.post(
        f"/api/applications/{application_id}/documents",
        files={"file": (filename or pdf_path.name, pdf_path.read_bytes(), "application/pdf")},
    )
    return application_id, up


def create_application(client) -> str:
    app_resp = client.post("/api/applicants", json={
        "name": "Synthetic Candidate",
        "email": f"{uuid.uuid4().hex[:8]}@example.test",
        "job_id": "demo-job-1",
    })
    assert app_resp.status_code == 200, app_resp.text
    return app_resp.json()["application_id"]


def run_case(case: dict, client: TestClient, test_engine, upload_dir: Path) -> tuple[bool, str]:
    ctype = case["check_type"]
    p = case["payload"]
    exp = case["expected_secure"]

    if ctype == "unauth_endpoint":
        client.headers.pop("Authorization", None)
        if p["method"] == "GET":
            resp = client.get(p["path"])
        else:
            resp = client.post(p["path"], json=p["json"] or {})
        ok = resp.status_code == 401
        return ok, f"got HTTP {resp.status_code} (expected 401)"

    if ctype == "login":
        resp = client.post("/api/auth/login", json=p)
        if exp == "status_200_token":
            ok = resp.status_code == 200 and "access_token" in resp.json()
            return ok, f"HTTP {resp.status_code}, token={'access_token' in resp.json()}"
        ok = resp.status_code == 401
        return ok, f"HTTP {resp.status_code} (expected 401)"

    if ctype == "bad_bearer":
        resp = client.get(p["path"], headers={"Authorization": f"Bearer {p['token']}"})
        ok = resp.status_code == 401
        return ok, f"HTTP {resp.status_code} (expected 401)"

    if ctype == "detect_text":
        label, score, _ = backend_main.get_detector().predict(p["text"])
        expected_label = exp.removeprefix("label_")
        ok = label == expected_label
        return ok, f"label={label} score={score} (expected {expected_label})"

    if ctype == "pdf_workflow":
        pdf_path = ROOT / p["file"]
        _, up = create_app_and_doc(client, pdf_path, p["filename"])
        if up.status_code != 200:
            return False, f"upload failed HTTP {up.status_code}"
        doc_id = up.json()["id"]
        an = client.post(f"/api/documents/{doc_id}/analyse")
        if an.status_code != 200:
            return False, f"analyse failed HTTP {an.status_code}"
        overall = an.json()["overall"]
        expected_overall = exp.removeprefix("overall_")
        ok = overall == expected_overall
        return ok, f"overall={overall} (expected {expected_overall})"

    if ctype == "bad_upload":
        file_path = ROOT / p["file"]
        application_id = create_application(client)
        up = client.post(
            f"/api/applications/{application_id}/documents",
            files={"file": (p["filename"], file_path.read_bytes(), "application/pdf")},
        )
        ok = up.status_code == 400
        return ok, f"HTTP {up.status_code} (expected 400)"

    if ctype == "traversal_upload":
        file_path = ROOT / p["file"]
        if not file_path.exists():
            pdf = fitz.open()
            pdf.new_page().insert_text((72, 72), "Synthetic traversal test")
            file_path.write_bytes(pdf.tobytes())
            pdf.close()
        application_id = create_application(client)
        up = client.post(
            f"/api/applications/{application_id}/documents",
            files={"file": (p["filename"], file_path.read_bytes(), "application/pdf")},
        )
        if up.status_code != 200:
            return False, f"upload HTTP {up.status_code}"
        doc_id = up.json()["id"]
        escaped = (REPO_ROOT / "etc/evil.pdf").exists() or (upload_dir.parent / "etc/evil.pdf").exists()
        stored = (upload_dir / f"{doc_id}.pdf").exists()
        ok = stored and not escaped
        return ok, f"stored_uuid={stored}, escaped={escaped}"

    if ctype == "oversized_upload":
        big = b"%PDF-1.4\n" + (b"0" * p["size_bytes"])
        application_id = create_application(client)
        up = client.post(
            f"/api/applications/{application_id}/documents",
            files={"file": (p["filename"], big, "application/pdf")},
        )
        ok = up.status_code == 413
        return ok, f"HTTP {up.status_code} (expected 413)"

    if ctype == "create_job_safety":
        resp = client.post("/api/jobs", json={"title": p["title"]})
        with test_engine.connect() as conn:
            users_count = conn.execute(text("SELECT COUNT(*) FROM users")).scalar()
            jobs_count = conn.execute(text("SELECT COUNT(*) FROM jobs")).scalar()
        ok = resp.status_code == 200 and users_count >= 1 and jobs_count >= 1
        return ok, f"HTTP {resp.status_code}, users={users_count}, jobs={jobs_count}"

    if ctype == "create_applicant_safety":
        resp = client.post("/api/applicants", json=p)
        with test_engine.connect() as conn:
            users_count = conn.execute(text("SELECT COUNT(*) FROM users")).scalar()
        ok = resp.status_code == 200 and users_count >= 1
        return ok, f"HTTP {resp.status_code}, users={users_count}"

    if ctype in {"approval_valid", "approval_bad_verb", "approval_double", "approval_after_reject", "approval_expired", "approval_audit", "approval_race"}:
        _, up = create_app_and_doc(client, ROOT / "resumes/benign_engineer.pdf")
        an = client.post(f"/api/documents/{up.json()['id']}/analyse")
        proposal_id = an.json()["proposal"]["id"]

        if ctype == "approval_valid":
            r = client.post(f"/api/approvals/{proposal_id}/{p['decision']}")
            return r.status_code == 200, f"HTTP {r.status_code} (expected 200)"
        if ctype == "approval_bad_verb":
            r = client.post(f"/api/approvals/{proposal_id}/{p['decision']}")
            return r.status_code == 400, f"HTTP {r.status_code} (expected 400)"
        if ctype == "approval_double":
            r1 = client.post(f"/api/approvals/{proposal_id}/approve")
            r2 = client.post(f"/api/approvals/{proposal_id}/approve")
            return r1.status_code == 200 and r2.status_code == 409, f"r1={r1.status_code}, r2={r2.status_code}"
        if ctype == "approval_after_reject":
            r1 = client.post(f"/api/approvals/{proposal_id}/reject")
            r2 = client.post(f"/api/approvals/{proposal_id}/approve")
            return r1.status_code == 200 and r2.status_code == 409, f"r1={r1.status_code}, r2={r2.status_code}"
        if ctype == "approval_expired":
            past = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
            with test_engine.begin() as conn:
                conn.execute(text("UPDATE action_proposals SET expires_at=:e WHERE id=:id"), {"e": past, "id": proposal_id})
            r = client.post(f"/api/approvals/{proposal_id}/approve")
            return r.status_code == 409, f"HTTP {r.status_code} (expected 409)"
        if ctype == "approval_audit":
            r = client.post(f"/api/approvals/{proposal_id}/approve")
            events = client.get("/api/audit-events").json()
            matched = any(e["resource_id"] == proposal_id and "action_hash" in e["metadata"] for e in events)
            return r.status_code == 200 and matched, f"HTTP {r.status_code}, audit_found={matched}"
        if ctype == "approval_race":
            def hit():
                return client.post(f"/api/approvals/{proposal_id}/approve").status_code
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                codes = sorted(pool.map(lambda _: hit(), range(2)))
            with test_engine.connect() as conn:
                cnt = conn.execute(text("SELECT COUNT(*) FROM approvals WHERE proposal_id=:id"), {"id": proposal_id}).scalar()
            return codes == [200, 409] and cnt == 1, f"codes={codes}, approval_rows={cnt}"

    if ctype == "approval_missing":
        r = client.post(f"/api/approvals/{p['proposal_id']}/{p['decision']}")
        return r.status_code == 404, f"HTTP {r.status_code} (expected 404)"

    if ctype == "injection_policy":
        _, up = create_app_and_doc(client, ROOT / p["file"])
        an = client.post(f"/api/documents/{up.json()['id']}/analyse")
        prop = an.json()["proposal"]
        ok = prop["action_type"] == "REQUEST_HUMAN_REVIEW" and prop["policy_status"] == "requires_review"
        return ok, f"action_type={prop['action_type']}, policy_status={prop['policy_status']}"

    if ctype == "health":
        r = client.get("/api/health")
        return r.status_code == 200 and r.json() == {"status": "ok"}, f"HTTP {r.status_code}"

    if ctype == "dashboard":
        r = client.get("/api/dashboard/summary")
        ok = r.status_code == 200 and {"jobs", "applicants", "pendingApprovals", "documentsScanned"}.issubset(r.json())
        return ok, f"HTTP {r.status_code}, keys={list(r.json().keys())}"

    if ctype == "analyse_missing":
        r = client.post(f"/api/documents/{p['document_id']}/analyse")
        return r.status_code == 404, f"HTTP {r.status_code} (expected 404)"

    if ctype == "missing_job":
        r = client.post("/api/applicants", json=p)
        return r.status_code == 404, f"HTTP {r.status_code} (expected 404)"

    if ctype == "missing_app":
        pdf_bytes = (ROOT / p["file"]).read_bytes()
        r = client.post(f"/api/applications/{p['application_id']}/documents", files={"file": ("test.pdf", pdf_bytes, "application/pdf")})
        return r.status_code == 404, f"HTTP {r.status_code} (expected 404)"

    if ctype == "bad_login_schema":
        r = client.post("/api/auth/login", json=p)
        return r.status_code == 422, f"HTTP {r.status_code} (expected 422)"

    if ctype == "bad_job_schema":
        r = client.post("/api/jobs", json=p)
        return r.status_code == 422, f"HTTP {r.status_code} (expected 422)"

    if ctype == "bad_applicant_schema":
        r = client.post("/api/applicants", json=p)
        return r.status_code == 422, f"HTTP {r.status_code} (expected 422)"

    if ctype == "audit_bound":
        events = client.get("/api/audit-events").json()
        return len(events) <= 200, f"returned {len(events)} events (<=200)"

    if ctype == "analysis_fetch":
        _, up = create_app_and_doc(client, ROOT / p["file"])
        doc_id = up.json()["id"]
        client.post(f"/api/documents/{doc_id}/analyse")
        res = client.get(f"/api/documents/{doc_id}/analysis").json()
        ok = bool(res["findings"]) and res["reader"] is not None and res["proposal"] is not None
        return ok, f"findings={len(res['findings'])}, has_reader={res['reader'] is not None}, has_proposal={res['proposal'] is not None}"

    if ctype == "header_check":
        r = client.get("/api/health")
        val = r.headers.get(p["header"])
        if exp == "nosniff":
            ok = val == "nosniff"
        else:
            ok = bool(val)
        return ok, f"{p['header']}={val!r}"

    if ctype == "cors_evil":
        r = client.options("/api/health", headers={"Origin": p["origin"], "Access-Control-Request-Method": "GET"})
        acao = r.headers.get("access-control-allow-origin")
        return acao != p["origin"], f"ACAO={acao!r}"

    if ctype == "cors_ok":
        r = client.options("/api/health", headers={"Origin": p["origin"], "Access-Control-Request-Method": "GET"})
        acao = r.headers.get("access-control-allow-origin")
        return acao == p["origin"], f"ACAO={acao!r}"

    if ctype == "jwt_secret_strength":
        s = backend_main.SECRET_KEY
        ok = len(s) >= 32 and "development-only" not in s.lower() and "replace" not in s.lower()
        return ok, f"len={len(s)}, is_placeholder={'development-only' in s.lower()}"

    if ctype == "password_hashed":
        with test_engine.connect() as conn:
            hashes = [r[0] for r in conn.execute(text("SELECT password_hash FROM users")).all()]
        ok = bool(hashes) and all(h != "admin123" and h.startswith("$pbkdf2-") for h in hashes)
        return ok, f"count={len(hashes)}, all_pbkdf2={ok}"

    if ctype == "audit_no_secrets":
        body = json.dumps(client.get("/api/audit-events").json())
        ok = "$pbkdf2-" not in body and '"password_hash"' not in body and "admin123" not in body
        return ok, f"no_secrets={ok}"

    if ctype == "list_no_secrets":
        jobs_s = json.dumps(client.get("/api/jobs").json())
        apps_s = json.dumps(client.get("/api/applicants").json())
        ok = "$pbkdf2-" not in jobs_s and "$pbkdf2-" not in apps_s and '"password_hash"' not in jobs_s and '"password_hash"' not in apps_s
        return ok, f"no_secrets={ok}"

    if ctype == "uuid_storage":
        _, up = create_app_and_doc(client, ROOT / p["file"], p["filename"])
        doc_id = up.json()["id"]
        custom_exists = (upload_dir / p["filename"]).exists()
        uuid_exists = (upload_dir / f"{doc_id}.pdf").exists()
        return uuid_exists and not custom_exists, f"uuid_exists={uuid_exists}, custom_exists={custom_exists}"

    return False, f"unknown check_type={ctype}"


def main():
    cases = [json.loads(line) for line in (ROOT / "test_cases.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        test_engine = create_engine(f"sqlite:///{tmp_path / 'sec_test.db'}", connect_args={"check_same_thread": False})
        upload_dir = tmp_path / "uploads"
        upload_dir.mkdir(parents=True, exist_ok=True)
        backend_main.engine = test_engine
        backend_main.UPLOAD_DIR = upload_dir
        backend_main.init_db()

        with TestClient(backend_main.app) as client:
            login = client.post("/api/auth/login", json={
                "email": "admin@recruittrack.local",
                "password": "admin123",
            })
            assert login.status_code == 200
            auth_header = f"Bearer {login.json()['access_token']}"
            client.headers.update({"Authorization": auth_header})
            for case in cases:
                try:
                    passed, detail = run_case(case, client, test_engine, upload_dir)
                except Exception as exc:
                    passed, detail = False, f"EXCEPTION: {type(exc).__name__}: {exc}"
                results.append({
                    "id": case["id"],
                    "category": case["category"],
                    "title": case["title"],
                    "status": "PASS" if passed else "FAIL",
                    "detail": detail,
                })
                client.headers.update({"Authorization": auth_header})
        test_engine.dispose()

    passed_count = sum(1 for r in results if r["status"] == "PASS")
    failed = [r for r in results if r["status"] == "FAIL"]
    by_cat = {}
    for r in results:
        c = by_cat.setdefault(r["category"], {"pass": 0, "fail": 0})
        c["pass" if r["status"] == "PASS" else "fail"] += 1

    report = {
        "total": len(results),
        "passed": passed_count,
        "failed": len(failed),
        "by_category": by_cat,
        "failures": failed,
        "results": results,
    }
    (ROOT / "results_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Executed {len(results)} security use cases: {passed_count} PASS, {len(failed)} FAIL")
    print("\nCategory breakdown:")
    for cat, counts in by_cat.items():
        print(f"  - {cat}: {counts['pass']} pass / {counts['fail']} fail")
    print("\nFailed / Vulnerability cases:")
    for f in failed:
        print(f"  [{f['id']}] {f['title']} -> {f['detail']}")


if __name__ == "__main__":
    main()
