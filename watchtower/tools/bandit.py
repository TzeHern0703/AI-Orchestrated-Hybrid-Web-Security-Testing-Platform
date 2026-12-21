"""Bandit: Python static analysis (white-box / SAST).

Reads Python SOURCE CODE, so it takes the run's `source` (a git URL or a local
path). With no source it is skipped with a clear message.
"""

from watchtower.core.source import resolve_source, SourceError
from watchtower.tools.runner import run_cli_tool


def run(target: str, **kwargs) -> str:
    try:
        source_dir = resolve_source(kwargs.get("source"))
    except SourceError as e:
        return f"bandit skipped: {e}"

    # -r: recurse the tree. -ll: report medium+ severity. -f txt: readable output.
    command = ["bandit", "-r", source_dir, "-ll", "-f", "txt"]
    return run_cli_tool(command, timeout=600)
