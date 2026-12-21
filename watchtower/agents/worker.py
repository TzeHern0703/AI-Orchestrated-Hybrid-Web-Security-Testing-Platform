import importlib
from concurrent.futures import ThreadPoolExecutor

from watchtower.core.state import AgentState

# Cap concurrent tool processes so a single step does not spawn an unbounded
# number of heavy scanners at once.
MAX_CONCURRENCY = 5


def _run_tool(tool_name: str, target: str, auth_metadata: dict, source: str | None) -> dict:
    try:
        tool_module = importlib.import_module(f"watchtower.tools.{tool_name}")
        # `source` reaches white-box tools; black-box tools accept **kwargs and
        # ignore it. Black-box tools attack `target`; white-box tools read `source`.
        raw_output = tool_module.run(target, auth_metadata=auth_metadata, source=source)
    except Exception as e:
        raw_output = f"Error: {e}"

    return {"target": target, "tool": tool_name, "output": raw_output}


def worker_node(state: AgentState) -> dict:
    next_step = state.get("next_step", "finish")
    available_tools = state.get("available_tools", [])
    auth_metadata = state.get("auth_metadata", {})

    # Handle single string or list of tools
    tools_to_run = [next_step] if isinstance(next_step, str) else next_step

    if "finish" in tools_to_run or not tools_to_run:
        return _step_result([])

    target = state["scope_targets"][0]
    source = state.get("source_target")
    runnable = [t for t in tools_to_run if t in available_tools]

    if not runnable:
        return _step_result([])

    if len(runnable) == 1:
        return _step_result([_run_tool(runnable[0], target, auth_metadata, source)])

    # Each tool is a blocking subprocess, so threads give real concurrency.
    # executor.map preserves input order, keeping observations deterministic.
    max_workers = min(len(runnable), MAX_CONCURRENCY)
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        observations = list(
            executor.map(lambda t: _run_tool(t, target, auth_metadata, source), runnable)
        )

    return _step_result(observations)


def _step_result(observations: list) -> dict:
    # `observations` accumulates across steps; `latest_observations` holds only
    # this step's results so downstream agents can review every tool that ran.
    return {"observations": observations, "latest_observations": observations}
