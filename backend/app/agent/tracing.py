import json
from datetime import datetime, timezone

from sqlalchemy import text


class AgentTrace:
    def __init__(self, engine):
        self.engine = engine

    def record(
        self,
        *,
        run_id: str,
        step: str,
        tool_name: str | None,
        model_name: str | None,
        status: str,
        input_hash: str,
        output_hash: str,
        latency_ms: int,
        metadata: dict | None = None,
    ) -> None:
        with self.engine.begin() as conn:
            conn.execute(text("""INSERT INTO agent_trace
                (id,run_id,step,tool_name,model_name,status,input_hash,output_hash,
                 latency_ms,metadata,created_at)
                VALUES (:id,:run_id,:step,:tool_name,:model_name,:status,:input_hash,
                 :output_hash,:latency_ms,:metadata,:created_at)"""), {
                "id": f"{run_id}:{step}:{datetime.now(timezone.utc).timestamp()}",
                "run_id": run_id,
                "step": step,
                "tool_name": tool_name,
                "model_name": model_name,
                "status": status,
                "input_hash": input_hash,
                "output_hash": output_hash,
                "latency_ms": latency_ms,
                "metadata": json.dumps(metadata or {}, sort_keys=True),
                "created_at": datetime.now(timezone.utc).isoformat(),
            })
