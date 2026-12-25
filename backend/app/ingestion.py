import hashlib
import ipaddress
import io
import re
import socket
import unicodedata
import zipfile
from email import policy
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import urlparse

import pymupdf as fitz
import httpx
from bs4 import BeautifulSoup
from docx import Document
from PIL import Image


MAX_DOCUMENT_BYTES = 15 * 1024 * 1024
MAX_TEXT_CHARS = 300_000
MAX_CHUNK_CHARS = 3000
CHUNK_OVERLAP_CHARS = 300


def io_bytes(content: bytes) -> io.BytesIO:
    return io.BytesIO(content)


def normalize_text(text_value: str) -> tuple[str, list[str]]:
    if not isinstance(text_value, str):
        return "", ["input was not text"]

    normalized = unicodedata.normalize("NFKC", text_value)
    warnings = []
    cleaned = []
    for char in normalized:
        category = unicodedata.category(char)
        if char in "\n\t":
            cleaned.append(char)
        elif category.startswith("C"):
            warnings.append(f"removed Unicode control format {category}")
        else:
            cleaned.append(char)

    result = "".join(cleaned).strip()
    return result[:MAX_TEXT_CHARS], list(dict.fromkeys(warnings))[:20]


def bounded_chunks(text_value: str) -> list[dict]:
    chunks = []
    start = 0
    chunk_no = 1
    while start < len(text_value):
        end = min(len(text_value), start + MAX_CHUNK_CHARS)
        chunks.append({
            "chunk": chunk_no,
            "text": text_value[start:end],
            "start_char": start,
            "end_char": end,
        })
        if end == len(text_value):
            break
        start = end - CHUNK_OVERLAP_CHARS
        chunk_no += 1
    return chunks


def extract_text(filename: str, content: bytes) -> dict:
    if len(content) > MAX_DOCUMENT_BYTES:
        raise ValueError("File exceeds 15 MB")

    suffix = Path(filename).suffix.lower()
    pages = []
    warnings = []
    sha256 = hashlib.sha256(content).hexdigest()

    if suffix == ".pdf" or content.startswith(b"%PDF"):
        try:
            pdf = fitz.open(stream=content, filetype="pdf")
        except Exception as exc:
            raise ValueError("The uploaded PDF is invalid") from exc
        if pdf.needs_pass:
            raise ValueError("Encrypted PDFs are not accepted")
        if pdf.page_count > 100:
            raise ValueError("PDF exceeds the 100 page processing limit")
        extracted_characters = 0
        for page_no in range(pdf.page_count):
            page = pdf.load_page(page_no)
            text_value = page.get_text("text")
            page_dict = page.get_text("dict")
            hidden_spans = []
            for block in page_dict.get("blocks", []):
                for line in block.get("lines", []):
                    for span in line.get("spans", []):
                        size = span.get("size", 0)
                        color = span.get("color", 0)
                        if size < 6 or color == 0xFFFFFF:
                            hidden_spans.append(span.get("text", ""))
            if hidden_spans:
                warnings.append(
                    f"page {page_no + 1} contains white or tiny text"
                )
            ocr_used = False
            if not text_value.strip():
                try:
                    import pytesseract
                    pixmap = page.get_pixmap(dpi=150, alpha=False)
                    text_value = pytesseract.image_to_string(
                        Image.open(io.BytesIO(pixmap.tobytes("png"))),
                        timeout=10,
                    )
                    if text_value.strip():
                        ocr_used = True
                        warnings.append(f"page {page_no + 1} extracted using OCR")
                    else:
                        warnings.append(f"page {page_no + 1} has no extractable text")
                except (ImportError, OSError, RuntimeError) as exc:
                    text_value = ""
                    warnings.append(f"OCR failed on page {page_no + 1}: {exc}")
            normalized, text_warnings = normalize_text(text_value)
            remaining_chars = MAX_TEXT_CHARS - extracted_characters
            normalized = normalized[:max(0, remaining_chars)]
            extracted_characters += len(normalized)
            warnings.extend(text_warnings)
            pages.append({
                "page": page_no + 1,
                "text": normalized,
                "kind": "ocr" if ocr_used else "text",
            })
        return {"filename": filename, "sha256": sha256, "format": "pdf",
                "pages": pages, "warnings": warnings}

    if suffix == ".docx":
        try:
            archive = zipfile.ZipFile(io.BytesIO(content))
            names = set(archive.namelist())
            if len(names) > 200 or sum(info.file_size for info in archive.infolist()) > 100 * 1024 * 1024:
                raise ValueError("DOCX archive exceeds extraction limits")
            if any(
                info.compress_size and info.file_size / info.compress_size > 100
                for info in archive.infolist()
            ):
                raise ValueError("DOCX archive compression ratio exceeds the limit")
            if "word/vbaProject.bin" in names:
                raise ValueError("Macro-bearing DOCX files are not accepted")
            document = Document(io.BytesIO(content))
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("The uploaded DOCX is invalid or encrypted") from exc
        parts = [
            paragraph.text
            for paragraph in document.paragraphs
            if paragraph.text.strip()
        ]
        parts.extend(
            cell.text
            for table in document.tables
            for row in table.rows
            for cell in row.cells
            if cell.text.strip()
        )
        for section in document.sections:
            for header_footer in (
                section.header,
                section.footer,
                section.first_page_header,
                section.first_page_footer,
            ):
                parts.extend(
                    paragraph.text
                    for paragraph in header_footer.paragraphs
                    if paragraph.text.strip()
                )
        normalized = "\n".join(parts)
        normalized, text_warnings = normalize_text(normalized)
        return {"filename": filename, "sha256": sha256, "format": "docx",
                "pages": [{"page": 1, "text": normalized, "kind": "text"}],
                "warnings": text_warnings}

    if suffix in {".txt", ".md"}:
        try:
            text_value = content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Text files must be UTF-8 encoded") from exc
        normalized, text_warnings = normalize_text(text_value)
        return {"filename": filename, "sha256": sha256, "format": "text",
                "pages": [{"page": 1, "text": normalized, "kind": "text"}],
                "warnings": text_warnings}

    if suffix in {".html", ".htm"}:
        soup = BeautifulSoup(content, "html.parser")
        for selector in ("script", "style", "iframe", "object", "embed"):
            for element in soup.select(selector):
                element.decompose()
        hidden = soup.select("[hidden], [aria-hidden='true']")
        hidden.extend(
            element for element in soup.find_all(style=True)
            if re.search(
                r"(?:display\s*:\s*none|visibility\s*:\s*hidden)",
                element.get("style", ""),
                flags=re.IGNORECASE,
            )
        )
        hidden_text = "\n".join(
            element.get_text(" ") for element in hidden
        )
        if hidden:
            for element in hidden:
                if element.parent is not None:
                    element.decompose()
        visible_text = soup.get_text(" ")
        normalized, text_warnings = normalize_text(
            visible_text + ("\n" + hidden_text if hidden_text else "")
        )
        if hidden:
            text_warnings.append("hidden HTML text was detected and scanned")
        return {"filename": filename, "sha256": sha256, "format": "html",
                "pages": [{"page": 1, "text": normalized, "kind": "text"}],
                "warnings": text_warnings}

    if suffix == ".eml":
        message = BytesParser(policy=policy.default).parsebytes(content)
        parts = []
        if message.is_multipart():
            for part in message.walk():
                if part.is_multipart():
                    continue
                content_type = part.get_content_type()
                if content_type in {"text/plain", "text/html"}:
                    try:
                        part_text = part.get_content()
                    except Exception:
                        part_text = ""
                    if content_type == "text/html":
                        part_text = BeautifulSoup(part_text, "html.parser").get_text(" ")
                    parts.append(part_text)
        else:
            parts.append(message.get_content())
        text_value = "\n".join(part for part in parts if isinstance(part, str))
        normalized, text_warnings = normalize_text(text_value)
        return {"filename": filename, "sha256": sha256, "format": "eml",
                "pages": [{"page": 1, "text": normalized, "kind": "email"}],
                "warnings": text_warnings}

    if suffix in {".png", ".jpg", ".jpeg", ".tiff", ".bmp"}:
        try:
            import pytesseract
            image = Image.open(io_bytes(content))
            text_value = pytesseract.image_to_string(image)
        except ImportError as exc:
            raise ValueError("OCR is not configured on this server") from exc
        except Exception as exc:
            raise ValueError("The uploaded image could not be opened or OCR-processed") from exc
        normalized, text_warnings = normalize_text(text_value)
        if not normalized:
            text_warnings.append("OCR returned no text")
        return {"filename": filename, "sha256": sha256, "format": "image",
                "pages": [{"page": 1, "text": normalized, "kind": "ocr"}],
                "warnings": text_warnings}

    raise ValueError("Unsupported document format")





def validate_https_url(raw_url: str) -> str:
    parsed = urlparse(raw_url)
    if parsed.scheme.lower() != "https":
        raise ValueError("Only HTTPS links are allowed")
    if not parsed.hostname:
        raise ValueError("URL hostname is missing")
    if parsed.username or parsed.password:
        raise ValueError("URL credentials are not allowed")

    addresses = socket.getaddrinfo(parsed.hostname, 443)
    for address in addresses:
        ip = ipaddress.ip_address(address[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError("Private-network destinations are blocked")
    return raw_url


def download_allowlisted_url(raw_url: str, timeout: float = 8.0, max_bytes: int = MAX_DOCUMENT_BYTES):
    validate_https_url(raw_url)
    with httpx.Client(follow_redirects=False, timeout=timeout) as client:
        response = client.get(raw_url)
        for _ in range(5):
            if response.status_code not in (301, 302, 303, 307, 308):
                break
            location = response.headers.get("location")
            if not location:
                raise ValueError("Redirect has no destination")
            validate_https_url(location)
            response = client.get(location)
        response.raise_for_status()
        content = response.content
    if len(content) > max_bytes:
        raise ValueError("Downloaded file exceeds the configured size limit")
    return content, response.headers.get("content-type", "").lower()
