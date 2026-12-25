import os

import httpx

from app.detector import get_detector
from app.llm_adapters import NvidiaPlanner, NvidiaWriter, OllamaReader


class ModelRouter:
    def __init__(self):
        self.reader_backend = os.getenv("READER_BACKEND", "deterministic").strip().lower()
        self.writer_backend = os.getenv("WRITER_BACKEND", "nvidia").strip().lower()
        self.planner_backend = os.getenv("PLANNER_BACKEND", "nvidia").strip().lower()
        self.detector_factory = get_detector
        self.writer_factory = NvidiaWriter

    def detect(self, text: str) -> tuple[str, float, str]:
        return self.detector_factory().predict(text)

    def detector_name(self) -> str:
        return type(self.detector_factory()).__name__

    def locate_detector_match(
        self,
        text: str,
        label: str,
    ) -> tuple[int, int] | None:
        detector = self.detector_factory()
        locate = getattr(detector, "locate", None)
        return locate(text, label) if callable(locate) else None

    def read(self, text: str):
        if self.reader_backend == "ollama":
            return OllamaReader().read(text)
        return None

    def plan(self, goal: str, tools: list[dict]) -> dict:
        if self.planner_backend == "nvidia":
            try:
                return NvidiaPlanner().plan(goal, tools)
            except (RuntimeError, httpx.HTTPError):
                pass
        return {
            "reasoning": "Deterministic fallback plan; NVIDIA planner was unavailable.",
            "tool_calls": [],
        }

    def draft(self, template_id: str, recipient: str, context: dict):
        if self.writer_backend != "nvidia":
            raise RuntimeError("WRITER_BACKEND must be 'nvidia'")
        return self.writer_factory().draft(template_id, recipient, context)
