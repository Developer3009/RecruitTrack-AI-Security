import json
from datetime import datetime, timezone

from sqlalchemy import text


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


class CheckpointStore:
    def __init__(self, engine):
        self.engine = engine

    def save(
        self,
        *,
        run_id: str,
        state: str,
        completed_tools: list[str],
        input_hash: str,
        output_hash: str,
        retry_count: int,
        model_versions: dict,
        prompt_versions: dict,
        approval_state: str,
    ) -> None:
        with self.engine.begin() as conn:
            conn.execute(text("""INSERT INTO agent_checkpoints
                (run_id,state,completed_tools,input_hash,output_hash,retry_count,
                 model_versions,prompt_versions,approval_state,created_at)
                VALUES (:run_id,:state,:completed_tools,:input_hash,:output_hash,
                 :retry_count,:model_versions,:prompt_versions,:approval_state,:created_at)
                ON CONFLICT (run_id) DO UPDATE SET
                 state=excluded.state,
                 completed_tools=excluded.completed_tools,
                 input_hash=excluded.input_hash,
                 output_hash=excluded.output_hash,
                 retry_count=excluded.retry_count,
                 model_versions=excluded.model_versions,
                 prompt_versions=excluded.prompt_versions,
                 approval_state=excluded.approval_state,
                 created_at=excluded.created_at"""), {
                "run_id": run_id,
                "state": state,
                "completed_tools": json.dumps(completed_tools),
                "input_hash": input_hash,
                "output_hash": output_hash,
                "retry_count": retry_count,
                "model_versions": json.dumps(model_versions),
                "prompt_versions": json.dumps(prompt_versions),
                "approval_state": approval_state,
                "created_at": utcnow(),
            })

    def load(self, run_id: str) -> dict | None:
        with self.engine.connect() as conn:
            row = conn.execute(text("""SELECT * FROM agent_checkpoints
                WHERE run_id=:run_id"""), {"run_id": run_id}).mappings().first()
        if not row:
            return None
        result = dict(row)
        for key in ("completed_tools", "model_versions", "prompt_versions"):
            result[key] = json.loads(result[key] or "{}" if key != "completed_tools" else "[]")
        return result
