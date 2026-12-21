"""Semgrep: multi-language static analysis (white-box / SAST).

Reads SOURCE CODE, not a live target, so it takes the run's `source` (a git
URL or a local path). With no source it is skipped with a clear message, the
same way gitleaks skips a non-repository target.
"""

from watchtower.core.source import resolve_source, SourceError
from watchtower.tools.runner import run_cli_tool


def run(target: str, **kwargs) -> str:
    try:
        source_dir = resolve_source(kwargs.get("source"))
    except SourceError as e:
        return f"semgrep skipped: {e}"

    command = [
        "semgrep", "scan",
        "--config", "auto",
        "--quiet",
        "--timeout", "0",
        "--metrics", "off",
        source_dir,
    ]
    return run_cli_tool(command, timeout=600)
