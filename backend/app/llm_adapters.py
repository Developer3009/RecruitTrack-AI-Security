import json
import os
import re
from typing import Any

import httpx
from pydantic import BaseModel, Field, ValidationError

from app.prompt_loader import load_prompt


class ReaderEvidence(BaseModel):
    text: str = Field(min_length=1, max_length=1200)
    page: int = Field(ge=1)
    type: str = Field(min_length=1, max_length=40)
    value: str = Field(min_length=1, max_length=1200)


class ReaderPayload(BaseModel):
    candidate_name: str | None = None
    skills: list[str] = Field(default_factory=list, max_length=100)
    experience_years: float | None = Field(default=None, ge=0, le=60)
    education: list[str] = Field(default_factory=list, max_length=20)
    projects: list[str] = Field(default_factory=list, max_length=50)
    certifications: list[str] = Field(default_factory=list, max_length=50)
    evidence: list[ReaderEvidence] = Field(default_factory=list, max_length=200)
    missing_evidence: list[str] = Field(default_factory=list, max_length=100)


class WriterDraft(BaseModel):
    template_id: str
    subject: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=10000)
    recipient: str = Field(min_length=1, max_length=320)


class PlannerPayload(BaseModel):
    reasoning: str = Field(min_length=1, max_length=3000)
    tool_calls: list[dict[str, Any]] = Field(default_factory=list, max_length=20)


def extract_json_object(raw: str) -> dict[str, Any]:
    raw = raw.strip()
    if raw.startswith("```"):
        raw = raw.split("\n", 1)[-1].rsplit("```", 1)[0].strip()
    start = raw.find("{")
    end = raw.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("LLM did not return a JSON object")
    return json.loads(raw[start:end + 1])


class OllamaReader:
    def __init__(self):
        self.url = os.getenv("OLLAMA_URL", "http://localhost:11434/api/chat")
        self.model = os.getenv("OLLAMA_READER_MODEL", "llama3.2:3b")

    def read(self, normalized_text: str) -> ReaderPayload:
        system, _ = load_prompt("reader", "v1")
        user = (
            "Extract candidate identity, skills, education, experience, projects, "
            "certifications, missing evidence, and source evidence. Do not infer facts. "
            "For every fact in skills, education, projects, certifications, and experience, "
            "include an exact source quote in evidence with page, type, and value. Candidate text:\n"
            f"{normalized_text[:30000]}"
        )
        payload = {
            "model": self.model,
            "stream": False,
            "format": ReaderPayload.model_json_schema(),
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        response = httpx.post(self.url, json=payload, timeout=float(os.getenv("OLLAMA_TIMEOUT", "60")))
        response.raise_for_status()
        content = response.json().get("message", {}).get("content", "")
        try:
            result = ReaderPayload.model_validate(extract_json_object(content))
        except (json.JSONDecodeError, ValidationError, ValueError) as exc:
            raise RuntimeError(f"Ollama Reader returned invalid strict JSON: {exc}") from exc
        page_texts = _page_texts(normalized_text)
        valid_evidence = [
            item for item in result.evidence
            if item.value.casefold() in item.text.casefold()
            and any(
                item.text.casefold() in page_text.casefold()
                for page_no, page_text in page_texts
                if page_no == item.page
            )
        ]
        evidence_keys = {
            (item.page, item.type, item.value.casefold(), item.text.casefold())
            for item in valid_evidence
        }
        for skill in result.skills:
            for page_no, page_text in page_texts:
                start = page_text.casefold().find(skill.casefold())
                if start < 0:
                    continue
                line_start = page_text.rfind("\n", 0, start) + 1
                line_end = page_text.find("\n", start)
                if line_end < 0:
                    line_end = len(page_text)
                quote = page_text[line_start:line_end].strip()
                key = (page_no, "skill", skill.casefold(), quote.casefold())
                if key not in evidence_keys:
                    valid_evidence.append(ReaderEvidence(
                        text=quote,
                        page=page_no,
                        type="skill",
                        value=skill,
                    ))
                    evidence_keys.add(key)
                break
        return result.model_copy(update={"evidence": valid_evidence})


def _page_texts(normalized_text: str) -> list[tuple[int, str]]:
    matches = list(re.finditer(r"(?:^|\n)Page (\d+)\n", normalized_text))
    if not matches:
        return [(1, normalized_text)]
    pages = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(normalized_text)
        pages.append((int(match.group(1)), normalized_text[match.end():end].strip()))
    return pages


class NvidiaWriter:
    def __init__(self):
        self.url = os.getenv(
            "NVIDIA_API_URL",
            "https://integrate.api.nvidia.com/v1/chat/completions",
        )
        self.model = os.getenv(
            "NVIDIA_WRITER_MODEL",
            "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
        )
        self.api_key = os.getenv("NVIDIA_API_KEY", "")

    def draft(self, template_id: str, recipient: str, context: dict) -> WriterDraft:
        if not self.api_key:
            raise RuntimeError("NVIDIA_API_KEY is not configured")
        system, _ = load_prompt("writer", "v1")
        user = json.dumps({
            "template_id": template_id,
            "recipient": recipient,
            "context": context,
        })
        payload = {
            "model": self.model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "chat_template_kwargs": {"enable_thinking": False},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        response = httpx.post(
            self.url,
            headers=headers,
            json=payload,
            timeout=float(os.getenv("NVIDIA_TIMEOUT", "180")),
        )
        response.raise_for_status()
        content = response.json()["choices"][0]["message"]["content"]
        try:
            draft = WriterDraft.model_validate(extract_json_object(content))
        except (json.JSONDecodeError, ValidationError, ValueError) as exc:
            raise RuntimeError(f"NVIDIA Writer returned invalid strict JSON: {exc}") from exc
        if draft.template_id != template_id or draft.recipient != recipient:
            raise RuntimeError("Writer attempted to change the approved recipient or template")
        return draft


class NvidiaPlanner:
    def __init__(self):
        self.url = os.getenv(
            "NVIDIA_API_URL",
            "https://integrate.api.nvidia.com/v1/chat/completions",
        )
        self.model = os.getenv(
            "NVIDIA_PLANNER_MODEL",
            "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
        )
        self.api_key = os.getenv("NVIDIA_API_KEY", "")

    def plan(self, goal: str, tools: list[dict]) -> dict:
        if not self.api_key:
            raise RuntimeError("NVIDIA_API_KEY is not configured")
        system, _ = load_prompt("planner", "v1")
        payload = {
            "model": self.model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "chat_template_kwargs": {"enable_thinking": False},
            "messages": [
                {"role": "system", "content": system},
                {
                    "role": "user",
                    "content": json.dumps({
                        "goal": goal,
                        "tools": tools,
                    }),
                },
            ],
        }
        response = httpx.post(
            self.url,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=float(os.getenv("NVIDIA_TIMEOUT", "180")),
        )
        response.raise_for_status()
        content = response.json()["choices"][0]["message"]["content"]
        try:
            result = PlannerPayload.model_validate(extract_json_object(content))
        except (json.JSONDecodeError, ValidationError, ValueError) as exc:
            raise RuntimeError(f"NVIDIA Planner returned invalid JSON: {exc}") from exc
        return result.model_dump()
