import hashlib
import json
from pathlib import Path


PROMPT_DIR = Path(__file__).resolve().parent / "prompts"


def load_prompt(name: str, version: str = "v1") -> tuple[str, str]:
    manifest_path = PROMPT_DIR / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    prompt = manifest.get("prompts", {}).get(name)
    if not isinstance(prompt, dict) or version not in prompt.get("versions", {}):
        raise RuntimeError(f"Unknown prompt: {name}@{version}")
    record = prompt["versions"][version]
    path = PROMPT_DIR / record["file"]
    content = path.read_text(encoding="utf-8").strip()
    digest = hashlib.sha256(content.encode()).hexdigest()
    if record.get("sha256") != digest:
        raise RuntimeError(f"Prompt integrity mismatch: {name}@{version}")
    return content, digest
