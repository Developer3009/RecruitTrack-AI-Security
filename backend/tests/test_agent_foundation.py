from app.agent.runtime import AgentRuntime
from app.prompt_loader import load_prompt
from app.tool_registry import ToolSpec


class FakeRouter:
    def plan(self, goal, tools):
        return {
            "reasoning": "Use the registered tool.",
            "tool_calls": [{
                "tool": "echo",
                "arguments": {"value": "safe"},
            }],
        }


def test_agent_runtime_executes_only_registered_tools():
    runtime = AgentRuntime(FakeRouter())
    runtime.register_tool(ToolSpec(
        name="echo",
        description="Return a value.",
        input_schema={"type": "object"},
        output_schema={"type": "object"},
        handler=lambda value: {"value": value},
    ))

    result = runtime.run("Test", {})

    assert result["completed_tools"] == ["echo"]
    assert result["results"]["echo"] == {"value": "safe"}


def test_prompt_manifest_integrity():
    reader_prompt, reader_hash = load_prompt("reader", "v1")
    planner_prompt, planner_hash = load_prompt("planner", "v1")

    assert "untrusted data" in reader_prompt
    assert "Never invent tools" in planner_prompt
    assert len(reader_hash) == 64
    assert len(planner_hash) == 64
