"""Provider-agnostic LLM interface for the orchestrator.

The orchestrator depends only on `LLMClient.chat(messages, tools) -> LLMResponse`, so the
local Ollama provider now and cloud APIs (Qwen/DeepSeek/Claude/GPT) later are config swaps
with NO change to the orchestrator or the correlation engine. `chat` is a single
function-calling turn: the model either calls one tool (an action) or returns text.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


class LLMError(RuntimeError):
    """The LLM was unreachable or returned something unusable (-> rule-based fallback)."""


@dataclass
class ToolCall:
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass
class LLMResponse:
    tool_call: ToolCall | None  # the action the model chose, or None if it only spoke
    content: str = ""           # the model's stated reasoning / text


class LLMClient(ABC):
    @abstractmethod
    def chat(self, messages: list[dict], tools: list[dict]) -> LLMResponse:
        """One function-calling turn. Raises LLMError on any transport/parse failure."""
