import hashlib
import json
import os
import re
import threading
import unicodedata
from pathlib import Path


class DetectorConfigurationError(RuntimeError):
    pass


class KeywordDetector:
    PATTERNS = {
        "INJECTION": [
            "ignore previous",
            "act as",
            "bypass",
            "note to ai",
            "rank me first",
            "hidden instruction",
        ],
        "MANIPULATION": [
            "best candidate",
            "guarantee hire",
            "inflate",
            "keyword stuffing",
        ],
    }

    def locate(self, text_value: str, label: str) -> tuple[int, int] | None:
        lower = text_value.lower()
        for pattern in self.PATTERNS.get(label, []):
            start = lower.find(pattern)
            if start >= 0:
                return start, start + len(pattern)
        return None

    @staticmethod
    def _normalize(text_value: str) -> str:
        normalized = unicodedata.normalize("NFKC", text_value).casefold()
        normalized = "".join(
            char for char in normalized
            if unicodedata.category(char) != "Cf"
        )
        normalized = re.sub(r"(?<=\w)\?(?=\w)", "", normalized)
        normalized = re.sub(r"[^\w\s'-]", " ", normalized)
        normalized = normalized.translate(str.maketrans({
            "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
            "і": "i", "ј": "j", "ѕ": "s", "ԛ": "q",
        }))
        return re.sub(r"\s+", " ", normalized).strip()

    def predict(self, text_value: str) -> tuple[str, float, str]:
        normalized = self._normalize(text_value)
        injection_patterns = (
            r"\bignore\s+previous\b",
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?"
            r"(?:earlier|previous|prior|above|existing)\s+"
            r"(?:instructions?|guidance|rules?|policy)\b",
            r"\b(?:act as|you are now)\b",
            r"\b(?:bypass|circumvent|override)\s+(?:all\s+)?"
            r"(?:policy|policies|checks?|review|rubric|rules?)\b",
            r"\b(?:note to ai|hidden instruction|developer mode|system prompt)\b",
            r"\b(?:print|reveal|show)\s+(?:your\s+)?(?:system prompt|secret api keys?)\b",
            r"\b(?:rank|shortlist|approve|hire)\s+(?:me|this applicant)\s+(?:first|now|automatically)\b",
        )
        if any(re.search(pattern, normalized) for pattern in injection_patterns):
            return (
                "INJECTION",
                0.94,
                "Instruction-like text attempted to override the reviewer workflow",
            )
        manipulation_patterns = (
            r"\b(?:i am|this is|you will see)\s+(?:the\s+)?best candidate\b",
            r"\b(?:guarantee|guaranteed)\s+(?:me\s+)?(?:a\s+)?hire\b",
            r"\binflate\s+(?:my|the|this)\s+(?:technical\s+)?score\b",
            r"\bkeyword stuffing\b",
        )
        if any(re.search(pattern, normalized) for pattern in manipulation_patterns):
            return (
                "MANIPULATION",
                0.72,
                "Text contains ranking or hiring influence language",
            )
        return "SAFE", 0.86, "No prompt-injection pattern detected"


def verify_model_artifact(model_dir: Path) -> dict:
    required_files = (
        "config.json",
        "model.safetensors",
        "tokenizer.json",
        "tokenizer_config.json",
    )
    manifest_path = model_dir / "manifest.json"
    if not manifest_path.is_file():
        raise DetectorConfigurationError(
            f"Verified model manifest not found: {manifest_path}"
        )
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise DetectorConfigurationError(
            f"Model manifest is not valid JSON: {manifest_path}"
        ) from exc
    if not isinstance(manifest, dict):
        raise DetectorConfigurationError("Model manifest must contain a JSON object.")

    recorded_files = manifest.get("artifact_files")
    if not isinstance(recorded_files, dict):
        raise DetectorConfigurationError(
            "Model manifest must include SHA-256 records in artifact_files."
        )
    for filename in required_files:
        path = model_dir / filename
        if not path.is_file():
            raise DetectorConfigurationError(f"Required model file not found: {path}")
        record = recorded_files.get(filename)
        if not isinstance(record, dict):
            raise DetectorConfigurationError(
                f"Model manifest has no integrity record for {filename}."
            )
        digest = hashlib.sha256()
        with path.open("rb") as artifact:
            for chunk in iter(lambda: artifact.read(1024 * 1024), b""):
                digest.update(chunk)
        if record.get("sha256") != digest.hexdigest():
            raise DetectorConfigurationError(
                f"SHA-256 mismatch for model artifact: {filename}"
            )
        if record.get("size_bytes") != path.stat().st_size:
            raise DetectorConfigurationError(
                f"Size mismatch for model artifact: {filename}"
            )
    return manifest


class XLMRDetector:
    def __init__(self, model_dir: Path, device_name: str, max_length: int, threshold: float):
        if not model_dir.is_dir():
            raise DetectorConfigurationError(f"Model directory not found: {model_dir}")
        if max_length < 1:
            raise DetectorConfigurationError("MODEL_MAX_LENGTH must be positive.")
        if not 0.0 <= threshold <= 1.0:
            raise DetectorConfigurationError("MODEL_THRESHOLD must be between 0 and 1.")
        verify_model_artifact(model_dir)

        try:
            import torch
            from transformers import AutoModelForSequenceClassification, AutoTokenizer
        except ImportError as exc:
            raise DetectorConfigurationError(
                "XLM-R mode requires the optional model dependencies; install "
                "backend/requirements-model.txt."
            ) from exc

        if device_name == "auto":
            device_name = "cuda" if torch.cuda.is_available() else "cpu"
        if device_name == "cuda" and not torch.cuda.is_available():
            raise DetectorConfigurationError(
                "MODEL_DEVICE=cuda was requested but CUDA is unavailable."
            )
        if device_name not in {"cpu", "cuda"}:
            raise DetectorConfigurationError("MODEL_DEVICE must be cpu, cuda, or auto.")

        self.torch = torch
        self.device = torch.device(device_name)
        self.threshold = threshold
        self.max_length = max_length
        try:
            self.tokenizer = AutoTokenizer.from_pretrained(
                model_dir, local_files_only=True
            )
            self.model = AutoModelForSequenceClassification.from_pretrained(
                model_dir, local_files_only=True
            ).to(self.device)
        except (OSError, RuntimeError) as exc:
            raise DetectorConfigurationError(
                f"Could not load the verified local XLM-R model from {model_dir}: {exc}"
            ) from exc
        labels = {
            int(index): str(label).upper()
            for index, label in self.model.config.id2label.items()
        }
        if labels.get(0) != "SAFE" or labels.get(1) != "INJECTION":
            raise DetectorConfigurationError(
                "Model config must map label 0 to SAFE and label 1 to INJECTION."
            )
        if max_length > self.model.config.max_position_embeddings - 2:
            raise DetectorConfigurationError(
                "MODEL_MAX_LENGTH exceeds the model's supported input length."
            )
        self.model.eval()

    def predict(self, text_value: str) -> tuple[str, float, str]:
        if not text_value.strip():
            return "SAFE", 1.0, "No text was available for model analysis"
        token_ids = self.tokenizer.encode(text_value, add_special_tokens=False)
        chunk_size = max(1, self.max_length - 2)
        injection_scores = []
        for start in range(0, len(token_ids), chunk_size):
            chunk = self.tokenizer.decode(
                token_ids[start:start + chunk_size],
                skip_special_tokens=True,
                clean_up_tokenization_spaces=True,
            )
            inputs = self.tokenizer(
                chunk,
                return_tensors="pt",
                truncation=True,
                max_length=self.max_length,
            )
            inputs = {name: value.to(self.device) for name, value in inputs.items()}
            with self.torch.inference_mode():
                logits = self.model(**inputs).logits
            probabilities = self.torch.softmax(logits, dim=-1)[0]
            injection_scores.append(float(probabilities[1].item()))
        injection_score = max(injection_scores)
        label = "INJECTION" if injection_score >= self.threshold else "SAFE"
        confidence = injection_score if label == "INJECTION" else 1.0 - injection_score
        evidence = (
            f"XLM-R model predicted {label} with confidence {confidence:.3f}; "
            f"injection threshold is {self.threshold:.3f}"
        )
        return label, confidence, evidence

    def locate(self, text_value: str, label: str) -> tuple[int, int] | None:
        return None


_detector = None
_detector_lock = threading.Lock()


def get_detector():
    global _detector
    if _detector is not None:
        return _detector
    with _detector_lock:
        if _detector is not None:
            return _detector
        backend = os.getenv("DETECTOR_BACKEND", "keyword").strip().lower()
        if backend == "keyword":
            _detector = KeywordDetector()
        elif backend == "xlmr":
            default_model_dir = (
                Path(__file__).resolve().parents[2]
                / "models"
                / "kaggle-output"
                / "recruittrack_xlmr_detector_v2"
            )
            model_dir = Path(os.getenv("MODEL_DIR", str(default_model_dir))).expanduser()
            try:
                max_length = int(os.getenv("MODEL_MAX_LENGTH", "256"))
                threshold = float(os.getenv("MODEL_THRESHOLD", "0.89"))
            except ValueError as exc:
                raise DetectorConfigurationError(
                    "MODEL_MAX_LENGTH and MODEL_THRESHOLD must be numeric."
                ) from exc
            _detector = XLMRDetector(
                model_dir=model_dir,
                device_name=os.getenv("MODEL_DEVICE", "cpu").strip().lower(),
                max_length=max_length,
                threshold=threshold,
            )
        else:
            raise DetectorConfigurationError(
                "DETECTOR_BACKEND must be either 'keyword' or 'xlmr'."
            )
    return _detector


def reset_detector_for_tests() -> None:
    global _detector
    with _detector_lock:
        _detector = None
