"""njsscan: JavaScript / Node.js static analysis (white-box / SAST).

Reads JS/Node SOURCE CODE, so it takes the run's `source` (a git URL or a local
path). With no source it is skipped with a clear message. Pairs with semgrep
(multi-language) and bandit (Python) to cover JS/Node targets such as Juice
Shop and NodeGoat.
"""

from watchtower.core.source import resolve_source, SourceError
from watchtower.tools.runner import run_cli_tool


def run(target: str, **kwargs) -> str:
    try:
        source_dir = resolve_source(kwargs.get("source"))
    except SourceError as e:
        return f"njsscan skipped: {e}"

    # Plain-text output; njsscan recurses the directory it is given.
    command = ["njsscan", source_dir]
    return run_cli_tool(command, timeout=600)
