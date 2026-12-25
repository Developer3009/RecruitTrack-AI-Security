import hashlib
import json
import time
import uuid

from app.tool_registry import ToolRegistry


class AgentRuntime:
    def __init__(self, router, trace=None, checkpoint=None):
        self.router = router
        self.trace = trace
        self.checkpoint = checkpoint
        self.registry = ToolRegistry()

    def register_tool(self, spec) -> None:
        self.registry.register(spec)

    @staticmethod
    def _resolve_arguments(arguments: dict, results: dict) -> dict:
        resolved = {}
        for key, value in arguments.items():
            if isinstance(value, str) and value.startswith("$"):
                parts = value[1:].split(".")
                current = results
                for part in parts:
                    current = current[part]
                resolved[key] = current
            else:
                resolved[key] = value
        return resolved

    def run(self, goal: str, context: dict, *, run_id: str | None = None) -> dict:
        run_id = run_id or str(uuid.uuid4())
        input_hash = hashlib.sha256(
            json.dumps(context, sort_keys=True, default=str).encode()
        ).hexdigest()
        tools = self.registry.list_tools()
        started = time.monotonic()
        plan = self.router.plan(goal, tools)
        tool_calls = plan.get("tool_calls", [])
        if not isinstance(tool_calls, list):
            raise RuntimeError("Planner returned an invalid tool_calls list")
        if not tool_calls:
            tool_calls = context.get("default_tool_calls", [])

        completed = []
        results = {}
        for call in tool_calls:
            if not isinstance(call, dict):
                raise RuntimeError("Planner returned an invalid tool call")
            name = call.get("tool")
            arguments = call.get("arguments", {})
            if name not in {tool["name"] for tool in tools}:
                raise RuntimeError(f"Planner selected unknown tool: {name}")
            tool_started = time.monotonic()
            result = self.registry.execute(
                name,
                self._resolve_arguments(arguments, results),
            )
            completed.append(name)
            results[name] = result
            if self.trace:
                self.trace.record(
                    run_id=run_id,
                    step=f"tool:{name}",
                    tool_name=name,
                    model_name="nvidia-planner",
                    status="completed",
                    input_hash=hashlib.sha256(
                        json.dumps(arguments, sort_keys=True, default=str).encode()
                    ).hexdigest(),
                    output_hash=hashlib.sha256(
                        json.dumps(result, sort_keys=True, default=str).encode()
                    ).hexdigest(),
                    latency_ms=int((time.monotonic() - tool_started) * 1000),
                    metadata={"reasoning": plan.get("reasoning", "")},
                )

        output_hash = hashlib.sha256(
            json.dumps(results, sort_keys=True, default=str).encode()
        ).hexdigest()
        if self.checkpoint:
            self.checkpoint.save(
                run_id=run_id,
                state="completed",
                completed_tools=completed,
                input_hash=input_hash,
                output_hash=output_hash,
                retry_count=0,
                model_versions={"planner": "nvidia"},
                prompt_versions={"planner": "v1"},
                approval_state="human_review_required",
            )
        return {
            "run_id": run_id,
            "reasoning": plan.get("reasoning", ""),
            "completed_tools": completed,
            "results": results,
            "latency_ms": int((time.monotonic() - started) * 1000),
            "input_hash": input_hash,
            "output_hash": output_hash,
        }
