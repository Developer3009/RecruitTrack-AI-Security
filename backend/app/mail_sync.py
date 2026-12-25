import base64
import hashlib
import json
import logging
import re
import threading
import time
import uuid
from binascii import Error as Base64DecodeError
from datetime import datetime, timedelta, timezone
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path

import httpx
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.ingestion import MAX_DOCUMENT_BYTES
from app.mail_providers import (
    gmail_get_attachment,
    gmail_get_message,
    gmail_list_messages,
    refresh_gmail_access_token,
)

logger = logging.getLogger(__name__)
_sync_lock = threading.Lock()
_synced_marker = "gmail_api_sync"
_supported_extensions = {
    ".pdf", ".docx", ".txt", ".md", ".html", ".htm", ".eml",
    ".png", ".jpg", ".jpeg", ".tiff", ".bmp",
}
_resume_extensions = {".pdf", ".doc", ".docx", ".rtf", ".txt"}
_application_indicators = re.compile(
    r"\b(?:apply|applied|applying|application|applications|resume|resumes|"
    r"curriculum vitae|cv|candidate|interview|job opening|vacancy|vacancies|"
    r"recruitment|hiring|attached my)\b",
    re.IGNORECASE,
)


class MailboxError(RuntimeError):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _cipher(encryption_key: str) -> Fernet:
    if not encryption_key:
        raise MailboxError(503, "MAIL_TOKEN_ENCRYPTION_KEY is not configured")
    try:
        return Fernet(encryption_key.encode())
    except (TypeError, ValueError) as exc:
        raise MailboxError(503, "MAIL_TOKEN_ENCRYPTION_KEY is invalid") from exc


def save_gmail_account(engine, encryption_key: str, tokens: dict, email: str) -> None:
    access_token = tokens.get("access_token")
    refresh_token = tokens.get("refresh_token")
    if not isinstance(access_token, str) or not access_token:
        raise MailboxError(502, "Google did not return an access token")
    if not isinstance(refresh_token, str) or not refresh_token:
        raise MailboxError(502, "Google did not return a refresh token; reconnect Gmail with consent")

    expires_in = tokens.get("expires_in", 3600)
    try:
        tokens["expires_at"] = time.time() + max(0, int(expires_in))
    except (TypeError, ValueError) as exc:
        raise MailboxError(502, "Google returned an invalid token expiry") from exc

    encrypted = _cipher(encryption_key).encrypt(
        json.dumps(tokens, separators=(",", ":")).encode()
    ).decode()
    with engine.begin() as conn:
        conn.execute(text("""INSERT INTO mailbox_credentials
            (provider,email,encrypted_tokens,updated_at)
            VALUES ('gmail',:email,:tokens,:now)
            ON CONFLICT (provider) DO UPDATE SET
                email=excluded.email,
                encrypted_tokens=excluded.encrypted_tokens,
                updated_at=excluded.updated_at"""), {
                    "email": email,
                    "tokens": encrypted,
                    "now": datetime.now(timezone.utc).isoformat(),
        })


def load_gmail_account(engine, encryption_key: str) -> dict | None:
    with engine.connect() as conn:
        row = conn.execute(text("""SELECT email,encrypted_tokens
            FROM mailbox_credentials WHERE provider='gmail'""")).mappings().first()
    if not row:
        return None
    try:
        tokens = json.loads(
            _cipher(encryption_key).decrypt(row["encrypted_tokens"].encode())
        )
    except InvalidToken as exc:
        raise MailboxError(503, "Stored Gmail credentials cannot be decrypted") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MailboxError(503, "Stored Gmail credentials are invalid") from exc
    if not isinstance(tokens, dict):
        raise MailboxError(503, "Stored Gmail credentials are invalid")
    return {"email": row["email"], "tokens": tokens}


def disconnect_gmail(engine) -> None:
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM mailbox_credentials WHERE provider='gmail'"))


def gmail_connection_status(engine) -> dict:
    with engine.connect() as conn:
        credential = conn.execute(text("""SELECT email FROM mailbox_credentials
            WHERE provider='gmail'""")).mappings().first()
        sync = conn.execute(text("""SELECT last_sync_at,last_attempt_at,last_error,
            messages_scanned,attachments_queued,attachments_skipped FROM mailbox_sync_state
            WHERE provider='gmail'""")).mappings().first()
    return {
        "connected": credential is not None,
        "account_email": credential["email"] if credential else None,
        "last_sync_at": sync["last_sync_at"] if sync else None,
        "last_attempt_at": sync["last_attempt_at"] if sync else None,
        "last_error": sync["last_error"] if sync else None,
        "messages_scanned": sync["messages_scanned"] if sync else 0,
        "attachments_queued": sync["attachments_queued"] if sync else 0,
        "attachments_skipped": sync["attachments_skipped"] if sync else 0,
    }


def _write_sync_state(
    engine,
    *,
    last_sync_at: str | None = None,
    last_attempt_at: str | None = None,
    last_error: str | None = None,
    messages_scanned: int = 0,
    attachments_queued: int = 0,
    attachments_skipped: int = 0,
) -> None:
    with engine.begin() as conn:
        conn.execute(text("""INSERT INTO mailbox_sync_state
            (provider,last_sync_at,last_attempt_at,last_error,messages_scanned,attachments_queued,attachments_skipped)
            VALUES ('gmail',:last_sync,:last_attempt,:error,:messages,:attachments,:skipped)
            ON CONFLICT (provider) DO UPDATE SET
                last_sync_at=COALESCE(:last_sync,mailbox_sync_state.last_sync_at),
                last_attempt_at=COALESCE(:last_attempt,mailbox_sync_state.last_attempt_at),
                last_error=:error,
                messages_scanned=:messages,
                attachments_queued=:attachments,
                attachments_skipped=:skipped"""), {
                    "last_sync": last_sync_at,
                    "last_attempt": last_attempt_at,
                    "error": last_error,
                    "messages": messages_scanned,
                    "attachments": attachments_queued,
                    "skipped": attachments_skipped,
        })


def _message_parts(part: dict):
    yield part
    children = part.get("parts", [])
    if isinstance(children, list):
        for child in children:
            if isinstance(child, dict):
                yield from _message_parts(child)


class _HTMLTextParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text_parts = []

    def handle_data(self, data):
        self.text_parts.append(data)


def _message_text(payload: dict) -> str:
    text_parts = []
    for part in _message_parts(payload):
        mime_type = str(part.get("mimeType", "")).lower()
        if mime_type not in {"text/plain", "text/html"} or part.get("filename"):
            continue
        body = part.get("body", {})
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, str) or not data:
            continue
        decoded = _decode_body_data(data).decode("utf-8", errors="replace")
        if mime_type == "text/html":
            parser = _HTMLTextParser()
            parser.feed(decoded)
            parser.close()
            decoded = " ".join(parser.text_parts)
        text_parts.append(decoded)
        if sum(map(len, text_parts)) >= 50_000:
            break
    return "\n".join(text_parts)[:50_000]


def _safe_header(headers: list, wanted_name: str, limit: int) -> str:
    for header in headers:
        if isinstance(header, dict) and str(header.get("name", "")).casefold() == wanted_name:
            value = header.get("value", "")
            if isinstance(value, str):
                return "".join(char for char in value if char.isprintable())[:limit].strip()
    return ""


def _safe_filename(filename: str) -> str:
    basename = filename.replace("\\", "/").rsplit("/", 1)[-1]
    basename = "".join(char for char in basename if char.isprintable()).strip()
    return basename[:255]


def _decode_body_data(data: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
    except (ValueError, Base64DecodeError) as exc:
        raise MailboxError(502, "Gmail returned an invalid attachment encoding") from exc


def _received_at(internal_date) -> str:
    try:
        return datetime.fromtimestamp(int(internal_date) / 1000, timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return datetime.now(timezone.utc).isoformat()


def _normalize_match_text(value: str) -> str:
    return re.sub(r"[^a-z0-9+#]+", " ", value.casefold()).strip()


def _contains_match_term(normalized_text: str, term: str) -> bool:
    normalized_term = _normalize_match_text(term)
    if not normalized_term:
        return False
    return f" {normalized_term} " in f" {normalized_text} "


def _string_list(value) -> list[str]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            return []
    if isinstance(value, list):
        return [item.strip() for item in value if isinstance(item, str) and item.strip()]
    return []


def _job_match_terms(job: dict) -> list[str]:
    terms = _string_list(job.get("required_skills"))
    terms.extend(_string_list(job.get("preferred_skills")))
    rubric = job.get("screening_rubric")
    if isinstance(rubric, str):
        try:
            rubric = json.loads(rubric)
        except json.JSONDecodeError:
            rubric = {}
    if isinstance(rubric, dict):
        for criterion in rubric.get("criteria", []):
            if not isinstance(criterion, dict):
                continue
            name = criterion.get("name")
            if isinstance(name, str):
                terms.append(name)
            terms.extend(_string_list(criterion.get("terms")))
    return list(dict.fromkeys(term for term in terms if len(term) >= 3))


def _match_application_email(
    subject: str,
    body_text: str,
    attachment_names: list[str],
    jobs: list[dict],
) -> dict:
    normalized_text = _normalize_match_text(
        " ".join((subject, body_text, *attachment_names))
    )
    application_intent = bool(_application_indicators.search(normalized_text))
    has_resume_attachment = any(
        Path(name).suffix.lower() in _resume_extensions for name in attachment_names
    )
    candidates = []
    for job in jobs:
        title = str(job.get("title") or "").strip()
        title_match = _contains_match_term(normalized_text, title)
        matched_skills = [
            term for term in _job_match_terms(job)
            if _contains_match_term(normalized_text, term)
        ]
        score = (10 if title_match else 0) + len(matched_skills)
        if score:
            candidates.append((score, job, title_match, matched_skills))

    is_application_related = application_intent or (
        has_resume_attachment and any(candidate[2] for candidate in candidates)
    )
    if not is_application_related:
        return {
            "is_application_related": False,
            "suggested_job_id": None,
            "match_reason": None,
        }

    candidates.sort(key=lambda candidate: candidate[0], reverse=True)
    suggested_job_id = None
    match_reason = "Application-related email; no clear job-role match."
    if candidates and (
        len(candidates) == 1 or candidates[0][0] > candidates[1][0]
    ):
        _, job, title_match, matched_skills = candidates[0]
        suggested_job_id = job["id"]
        details = []
        if title_match:
            details.append(f"role title: {job['title']}")
        if matched_skills:
            details.append("skills: " + ", ".join(matched_skills[:5]))
        match_reason = "Matched " + "; ".join(details) + "."
    return {
        "is_application_related": True,
        "suggested_job_id": suggested_job_id,
        "match_reason": match_reason,
    }


def create_applicant_application(conn, sender: str, job_id: str) -> dict | None:
    sender_name, sender_email = parseaddr(sender or "")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", sender_email):
        return None
    if not conn.execute(text("SELECT 1 FROM jobs WHERE id=:id"), {
        "id": job_id,
    }).first():
        return None

    applicant = conn.execute(text("""SELECT id FROM applicants
        WHERE lower(email)=lower(:email) ORDER BY created_at LIMIT 1"""), {
            "email": sender_email,
    }).mappings().first()
    applicant_created = applicant is None
    if applicant:
        applicant_id = applicant["id"]
    else:
        applicant_id = str(uuid.uuid4())
        fallback_name = sender_email.split("@", 1)[0].replace(".", " ").replace("_", " ")
        candidate_name = (sender_name.strip() or fallback_name).strip()[:120]
        conn.execute(text("""INSERT INTO applicants
            (id,name,email,phone,status,created_at)
            VALUES (:id,:name,:email,'','new',:created_at)"""), {
                "id": applicant_id,
                "name": candidate_name,
                "email": sender_email,
                "created_at": datetime.now(timezone.utc).isoformat(),
        })

    application = conn.execute(text("""SELECT id FROM applications
        WHERE applicant_id=:applicant AND job_id=:job
        ORDER BY created_at LIMIT 1"""), {
            "applicant": applicant_id,
            "job": job_id,
    }).mappings().first()
    application_created = application is None
    if application:
        application_id = application["id"]
    else:
        application_id = str(uuid.uuid4())
        conn.execute(text("""INSERT INTO applications
            (id,applicant_id,job_id,status,created_at)
            VALUES (:id,:applicant,:job,'submitted',:created_at)"""), {
                "id": application_id,
                "applicant": applicant_id,
                "job": job_id,
                "created_at": datetime.now(timezone.utc).isoformat(),
        })
    return {
        "applicant_id": applicant_id,
        "application_id": application_id,
        "applicant_created": applicant_created,
        "application_created": application_created,
    }


def auto_confirm_matched_application_emails(engine) -> dict:
    counts = {
        "application_emails_auto_confirmed": 0,
        "applicants_created": 0,
        "applications_created": 0,
    }
    with engine.begin() as conn:
        rows = conn.execute(text("""SELECT id,provider_message_id,sender,suggested_job_id
            FROM job_application_emails
            WHERE status='suggested' AND suggested_job_id IS NOT NULL""")
        ).mappings().all()
        for row in rows:
            result = create_applicant_application(
                conn,
                row["sender"] or "",
                row["suggested_job_id"],
            )
            if not result:
                continue
            updated = conn.execute(text("""UPDATE job_application_emails
                SET status='confirmed',application_id=:application
                WHERE id=:id AND status='suggested'"""), {
                    "application": result["application_id"],
                    "id": row["id"],
            })
            if updated.rowcount != 1:
                continue
            conn.execute(text("""UPDATE resume_review_queue
                SET application_id=:application
                WHERE provider_message_id=:message
                  AND status='pending_review'"""), {
                    "application": result["application_id"],
                    "message": row["provider_message_id"],
            })
            counts["application_emails_auto_confirmed"] += 1
            counts["applicants_created"] += int(result["applicant_created"])
            counts["applications_created"] += int(result["application_created"])
    return counts


def _attachment_content(access_token: str, message_id: str, body: dict) -> bytes | None:
    size = body.get("size", 0)
    if not isinstance(size, int) or size < 0:
        raise MailboxError(502, "Gmail returned an invalid attachment size")
    if size > MAX_DOCUMENT_BYTES:
        return None
    data = body.get("data")
    if isinstance(data, str) and data:
        content = _decode_body_data(data)
    else:
        attachment_id = body.get("attachmentId")
        if not isinstance(attachment_id, str) or not attachment_id:
            return None
        attachment = gmail_get_attachment(access_token, message_id, attachment_id)
        data = attachment.get("data") if isinstance(attachment, dict) else None
        if not isinstance(data, str) or not data:
            return None
        content = _decode_body_data(data)
    return content if len(content) <= MAX_DOCUMENT_BYTES else None


def _refresh_if_needed(engine, encryption_key: str, account: dict) -> str:
    tokens = account["tokens"]
    access_token = tokens.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise MailboxError(409, "Gmail credentials are invalid; reconnect Gmail")
    expires_at = tokens.get("expires_at", 0)
    try:
        still_valid = float(expires_at) > time.time() + 60
    except (TypeError, ValueError):
        still_valid = False
    if still_valid:
        return access_token

    refresh_token = tokens.get("refresh_token")
    if not isinstance(refresh_token, str) or not refresh_token:
        raise MailboxError(409, "Gmail credentials expired; reconnect Gmail")
    refreshed = refresh_gmail_access_token(refresh_token)
    new_access_token = refreshed.get("access_token")
    if not isinstance(new_access_token, str) or not new_access_token:
        raise MailboxError(502, "Google did not return a refreshed access token")
    tokens.update(refreshed)
    tokens["refresh_token"] = refresh_token
    tokens["expires_at"] = time.time() + max(0, int(refreshed.get("expires_in", 3600)))
    save_gmail_account(engine, encryption_key, tokens, account["email"])
    return new_access_token


def _sync_error_label(exc: Exception) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        return f"Gmail returned HTTP {exc.response.status_code}"
    if isinstance(exc, httpx.HTTPError):
        return "Gmail connection failed"
    if isinstance(exc, SQLAlchemyError):
        return "Mailbox database sync failed"
    if isinstance(exc, OSError):
        return "Attachment storage failed"
    if isinstance(exc, (TypeError, ValueError, json.JSONDecodeError)):
        return "Gmail returned invalid data"
    return "Gmail credentials need attention"


def sync_gmail(engine, upload_dir: Path, encryption_key: str, initial_days: int) -> dict:
    if not _sync_lock.acquire(blocking=False):
        raise MailboxError(409, "A Gmail sync is already in progress")
    attempt_at = datetime.now(timezone.utc).isoformat()
    try:
        account = load_gmail_account(engine, encryption_key)
        if not account:
            raise MailboxError(409, "Connect a Gmail account before syncing")
        try:
            access_token = _refresh_if_needed(engine, encryption_key, account)
            auto_counts = auto_confirm_matched_application_emails(engine)
            with engine.connect() as conn:
                email_scan_state = conn.execute(text("""SELECT last_scan_at
                    FROM mailbox_email_scan_state WHERE provider='gmail'""")).mappings().first()
                jobs = conn.execute(text("""SELECT id,title,required_skills,
                    preferred_skills,screening_rubric FROM jobs WHERE status='active'""")
                ).mappings().all()
            if email_scan_state and email_scan_state["last_scan_at"]:
                since = int(datetime.fromisoformat(email_scan_state["last_scan_at"]).timestamp()) - 120
            else:
                since = int((datetime.now(timezone.utc) - timedelta(days=initial_days)).timestamp())
            query = f"in:inbox after:{since}"
            page_token = None
            messages_scanned = 0
            application_emails_found = 0
            job_matches_suggested = 0
            attachments_queued = 0
            attachments_skipped = 0
            application_emails_auto_confirmed = (
                auto_counts["application_emails_auto_confirmed"]
            )
            applicants_created = auto_counts["applicants_created"]
            applications_created = auto_counts["applications_created"]
            while True:
                page = gmail_list_messages(access_token, query, page_token)
                if not isinstance(page, dict) or not isinstance(page.get("messages", []), list):
                    raise MailboxError(502, "Gmail returned an invalid message list")
                for summary in page.get("messages", []):
                    message_id = summary.get("id") if isinstance(summary, dict) else None
                    if not isinstance(message_id, str) or not message_id:
                        raise MailboxError(502, "Gmail returned a message without an ID")
                    messages_scanned += 1
                    with engine.connect() as conn:
                        existing = conn.execute(text("""SELECT payload_hash
                            FROM mailbox_messages
                            WHERE provider='gmail' AND message_id=:message"""), {
                                "message": message_id,
                        }).mappings().first()
                        scanned = conn.execute(text("""SELECT 1
                            FROM mailbox_message_scans
                            WHERE provider_message_id=:message"""), {
                                "message": message_id,
                        }).first()
                    if scanned:
                        continue

                    message = gmail_get_message(access_token, message_id)
                    if not isinstance(message, dict):
                        raise MailboxError(502, "Gmail returned an invalid message")
                    payload = message.get("payload", {})
                    if not isinstance(payload, dict):
                        raise MailboxError(502, "Gmail returned an invalid message payload")
                    headers = payload.get("headers", [])
                    if not isinstance(headers, list):
                        headers = []
                    sender = _safe_header(headers, "from", 512)
                    subject = _safe_header(headers, "subject", 512)
                    received_at = _received_at(message.get("internalDate"))
                    body_text = _message_text(payload)
                    attachment_names = [
                        _safe_filename(part.get("filename"))
                        for part in _message_parts(payload)
                        if isinstance(part.get("filename"), str) and part.get("filename")
                    ]
                    match = _match_application_email(
                        subject, body_text, attachment_names, [dict(job) for job in jobs]
                    )
                    preview = message.get("snippet")
                    if not isinstance(preview, str) or not preview.strip():
                        preview = body_text[:400]
                    preview = "".join(char for char in preview if char.isprintable())[:500].strip()
                    queued_files = []
                    try:
                        for part_number, part in enumerate(_message_parts(payload)):
                            filename_value = part.get("filename")
                            body = part.get("body", {})
                            if not isinstance(filename_value, str) or not filename_value:
                                continue
                            if not match["is_application_related"]:
                                attachments_skipped += 1
                                continue
                            if not isinstance(body, dict):
                                attachments_skipped += 1
                                continue
                            filename = _safe_filename(filename_value)
                            suffix = Path(filename).suffix.lower()
                            if not filename or suffix not in _supported_extensions:
                                attachments_skipped += 1
                                continue
                            attachment_id = body.get("attachmentId") or part.get("partId") or f"part-{part_number}"
                            if not isinstance(attachment_id, str):
                                attachments_skipped += 1
                                continue
                            with engine.connect() as conn:
                                duplicate = conn.execute(text("""SELECT id FROM resume_review_queue
                                    WHERE provider_message_id=:message AND attachment_id=:attachment"""), {
                                        "message": message_id,
                                        "attachment": attachment_id,
                                }).first()
                            if duplicate:
                                continue
                            content = _attachment_content(access_token, message_id, body)
                            if content is None:
                                attachments_skipped += 1
                                continue
                            storage_key = f"{uuid.uuid4()}{suffix}"
                            file_path = upload_dir / storage_key
                            try:
                                file_path.write_bytes(content)
                            except OSError:
                                file_path.unlink(missing_ok=True)
                                raise
                            queued_files.append({
                                "id": str(uuid.uuid4()),
                                "attachment_id": attachment_id,
                                "filename": filename,
                                "content_type": str(part.get("mimeType", "application/octet-stream"))[:120],
                                "storage_key": storage_key,
                                "sha256": hashlib.sha256(content).hexdigest(),
                                "received_at": received_at,
                                "file_path": file_path,
                            })
                        with engine.begin() as conn:
                            inserted_attachment_count = 0
                            for item in queued_files:
                                inserted = conn.execute(text("""INSERT INTO resume_review_queue
                                    (id,provider_message_id,attachment_id,sender,subject,filename,
                                     content_type,storage_key,sha256,received_at,status,created_at)
                                    VALUES (:id,:message,:attachment,:sender,:subject,:filename,
                                     :content_type,:storage_key,:sha256,:received_at,
                                     'pending_review',:created_at)
                                    ON CONFLICT (provider_message_id,attachment_id) DO NOTHING"""), {
                                       "id": item["id"],
                                        "message": message_id,
                                       "attachment": item["attachment_id"],
                                        "sender": sender,
                                        "subject": subject,
                                       "filename": item["filename"],
                                       "content_type": item["content_type"],
                                       "storage_key": item["storage_key"],
                                       "sha256": item["sha256"],
                                       "received_at": item["received_at"],
                                        "created_at": datetime.now(timezone.utc).isoformat(),
                                })
                                if inserted.rowcount:
                                    attachments_queued += 1
                                    inserted_attachment_count += 1
                                else:
                                    item["file_path"].unlink(missing_ok=True)
                            status = "queued" if inserted_attachment_count else "processed"
                            if existing:
                                conn.execute(text("""UPDATE mailbox_messages
                                    SET status=:status,payload_hash=:marker
                                    WHERE provider='gmail' AND message_id=:message"""), {
                                        "status": status, "marker": _synced_marker,
                                        "message": message_id,
                                })
                            else:
                                conn.execute(text("""INSERT INTO mailbox_messages
                                    (id,provider,message_id,status,payload_hash,received_at)
                                    VALUES (:id,'gmail',:message,:status,:marker,:received)"""), {
                                        "id": str(uuid.uuid4()), "message": message_id,
                                        "status": status, "marker": _synced_marker,
                                        "received": received_at,
                                })
                            conn.execute(text("""INSERT INTO mailbox_message_scans
                                (provider_message_id,scanned_at)
                                VALUES (:message,:scanned_at)
                                ON CONFLICT (provider_message_id) DO NOTHING"""), {
                                    "message": message_id,
                                    "scanned_at": datetime.now(timezone.utc).isoformat(),
                            })
                            if match["is_application_related"]:
                                email_row_id = str(uuid.uuid4())
                                email_status = (
                                    "suggested" if match["suggested_job_id"] else "unmatched"
                                )
                                inserted_email = conn.execute(text("""INSERT INTO job_application_emails
                                    (id,provider_message_id,sender,subject,snippet,received_at,
                                     suggested_job_id,match_reason,status,created_at)
                                    VALUES (:id,:message,:sender,:subject,:snippet,:received,
                                     :job_id,:reason,:status,:created_at)
                                    ON CONFLICT (provider_message_id) DO NOTHING"""), {
                                        "id": email_row_id,
                                        "message": message_id,
                                        "sender": sender,
                                        "subject": subject,
                                        "snippet": preview,
                                        "received": received_at,
                                        "job_id": match["suggested_job_id"],
                                        "reason": match["match_reason"],
                                        "status": email_status,
                                        "created_at": datetime.now(timezone.utc).isoformat(),
                                })
                                if inserted_email.rowcount:
                                    application_emails_found += 1
                                    if match["suggested_job_id"]:
                                        job_matches_suggested += 1
                                        created = create_applicant_application(
                                            conn,
                                            sender,
                                            match["suggested_job_id"],
                                        )
                                        if created:
                                            conn.execute(text("""UPDATE job_application_emails
                                                SET status='confirmed',application_id=:application
                                                WHERE id=:id AND status='suggested'"""), {
                                                    "application": created["application_id"],
                                                    "id": email_row_id,
                                            })
                                            application_emails_auto_confirmed += 1
                                            applicants_created += int(
                                                created["applicant_created"]
                                            )
                                            applications_created += int(
                                                created["application_created"]
                                            )
                                            conn.execute(text("""UPDATE resume_review_queue
                                                SET application_id=:application
                                                WHERE provider_message_id=:message
                                                  AND status='pending_review'"""), {
                                                    "application": created["application_id"],
                                                    "message": message_id,
                                            })
                    except (MailboxError, httpx.HTTPError, OSError, TypeError, ValueError, SQLAlchemyError):
                        for item in queued_files:
                            item["file_path"].unlink(missing_ok=True)
                        raise
                next_token = page.get("nextPageToken")
                if not next_token:
                    break
                if not isinstance(next_token, str) or next_token == page_token:
                    raise MailboxError(502, "Gmail returned an invalid pagination token")
                page_token = next_token

            completed_at = datetime.now(timezone.utc).isoformat()
            with engine.begin() as conn:
                conn.execute(text("""INSERT INTO mailbox_email_scan_state
                    (provider,last_scan_at) VALUES ('gmail',:last_scan)
                    ON CONFLICT (provider) DO UPDATE SET last_scan_at=excluded.last_scan_at"""), {
                        "last_scan": completed_at,
                })
            _write_sync_state(
                engine,
                last_sync_at=completed_at,
                last_attempt_at=attempt_at,
                last_error=None,
                messages_scanned=messages_scanned,
                attachments_queued=attachments_queued,
                attachments_skipped=attachments_skipped,
            )
            return {
                "messages_scanned": messages_scanned,
                "application_emails_found": application_emails_found,
                "job_matches_suggested": job_matches_suggested,
                "application_emails_auto_confirmed": application_emails_auto_confirmed,
                "applicants_created": applicants_created,
                "applications_created": applications_created,
                "attachments_queued": attachments_queued,
                "attachments_skipped": attachments_skipped,
                "last_sync_at": completed_at,
            }
        except MailboxError as exc:
            if exc.status_code >= 500:
                _write_sync_state(
                    engine,
                    last_attempt_at=attempt_at,
                    last_error=exc.detail,
                )
                logger.warning("Gmail sync failed: %s", exc.detail)
            raise
        except (httpx.HTTPError, OSError, TypeError, ValueError, RuntimeError, SQLAlchemyError) as exc:
            label = _sync_error_label(exc)
            _write_sync_state(
                engine,
                last_attempt_at=attempt_at,
                last_error=label,
            )
            logger.warning("Gmail sync failed: %s", label)
            raise MailboxError(502, label) from exc
    finally:
        _sync_lock.release()
