import json

from app.llm_adapters import NvidiaWriter, OllamaReader, ReaderPayload


def test_ollama_reader_requests_schema_constrained_output(monkeypatch):
    response_payload = {
        "candidate_name": "Dev Joshi",
        "skills": ["RAG"],
        "experience_years": None,
        "education": [],
        "projects": [],
        "certifications": [],
        "evidence": [{
            "text": "Skills: RAG (retrieval-augmented generation).",
            "page": 1,
            "type": "skill",
            "value": "RAG",
        }],
        "missing_evidence": [],
    }
    request_payload = {}

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {"message": {"content": json.dumps(response_payload)}}

    def fake_post(url, *, json, timeout):
        request_payload.update(json)
        return FakeResponse()

    monkeypatch.setattr("app.llm_adapters.httpx.post", fake_post)

    result = OllamaReader().read("Skills: RAG (retrieval-augmented generation).")

    assert result.skills == ["RAG"]
    assert result.evidence[0].page == 1
    assert request_payload["format"] == ReaderPayload.model_json_schema()


def test_nvidia_writer_requests_json_object(monkeypatch):
    request_payload = {}
    response_payload = {
        "template_id": "follow-up",
        "subject": "Following up",
        "body": "Hello, this is a follow-up.",
        "recipient": "test@example.com",
    }

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {"choices": [{"message": {"content": json.dumps(response_payload)}}]}

    def fake_post(url, *, headers, json, timeout):
        request_payload.update(json)
        assert headers["Authorization"] == "Bearer test-key"
        return FakeResponse()

    monkeypatch.setenv("NVIDIA_API_KEY", "test-key")
    monkeypatch.setenv(
        "NVIDIA_WRITER_MODEL",
        "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
    )
    monkeypatch.setattr("app.llm_adapters.httpx.post", fake_post)

    result = NvidiaWriter().draft(
        "follow-up",
        "test@example.com",
        {"purpose": "configuration check"},
    )

    assert result.template_id == "follow-up"
    assert result.recipient == "test@example.com"
    assert request_payload["model"] == (
        "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning"
    )
    assert request_payload["response_format"] == {"type": "json_object"}
    assert request_payload["chat_template_kwargs"] == {"enable_thinking": False}


def test_ollama_reader_repairs_missing_skill_evidence(monkeypatch):
    response_payload = {
        "candidate_name": "E2E Candidate",
        "skills": ["Python", "RAG"],
        "experience_years": None,
        "education": [],
        "projects": [],
        "certifications": [],
        "evidence": [],
        "missing_evidence": [],
    }

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {"message": {"content": json.dumps(response_payload)}}

    monkeypatch.setattr(
        "app.llm_adapters.httpx.post",
        lambda url, *, json, timeout: FakeResponse(),
    )

    result = OllamaReader().read(
        "Page 1\nE2E Candidate\nSkills: Python, RAG"
    )

    assert [(item.value, item.page, item.text) for item in result.evidence] == [
        ("Python", 1, "Skills: Python, RAG"),
        ("RAG", 1, "Skills: Python, RAG"),
    ]
