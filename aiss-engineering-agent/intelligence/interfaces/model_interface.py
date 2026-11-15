"""Provider-independent model interface.

Defines the abstract contract that any future AI model provider must
satisfy.  The IntelligenceCore works exclusively against this interface —
it never calls external APIs directly.

P1.0 ships one concrete implementation: NullModelProvider (no-op).
This ensures IntelligenceCore works without any external AI service.

Future implementations (P1.1+):
    - LocalPyTorchProvider   — custom-trained local model
    - OllamaProvider         — local LLM via Ollama
    - (Optional) Any cloud provider — only if added by explicit user choice
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ModelCapability(str, Enum):
    """Capabilities a model provider may support."""
    TEXT_COMPLETION = "text_completion"
    EMBEDDING = "embedding"
    CLASSIFICATION = "classification"
    REASONING_HINT = "reasoning_hint"   # Provider can suggest hypotheses


@dataclass
class ModelRequest:
    """A request to a model provider."""
    prompt: str
    context: dict[str, Any] = field(default_factory=dict)
    max_tokens: int = 512
    temperature: float = 0.0            # Deterministic by default
    capability: ModelCapability = ModelCapability.TEXT_COMPLETION


@dataclass
class ModelResponse:
    """A response from a model provider."""
    text: str = ""
    tokens_used: int = 0
    model_id: str = ""
    provider: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    error: str = ""

    @property
    def succeeded(self) -> bool:
        return not self.error


class ModelProvider(ABC):
    """Abstract base class for all model providers.

    Implementations MUST be:
    - Deterministic at temperature=0 (same input → same output).
    - Non-blocking on failure (return ModelResponse with error set).
    - Resource-safe (no unbounded memory allocation).
    """

    @property
    @abstractmethod
    def provider_id(self) -> str:
        """Unique identifier for this provider."""

    @property
    @abstractmethod
    def capabilities(self) -> frozenset[ModelCapability]:
        """Set of capabilities this provider supports."""

    @abstractmethod
    def is_available(self) -> bool:
        """Return True if the provider is ready to serve requests."""

    @abstractmethod
    def complete(self, request: ModelRequest) -> ModelResponse:
        """Execute a model request and return a response.

        Must never raise — return ModelResponse(error=...) on failure.
        """


class NullModelProvider(ModelProvider):
    """No-op model provider.

    Used when no external model is configured.  The IntelligenceCore
    functions entirely without a model provider in P1.0 — all reasoning
    is handled by the built-in rule-based + Bayesian engine.
    """

    @property
    def provider_id(self) -> str:
        return "null"

    @property
    def capabilities(self) -> frozenset[ModelCapability]:
        return frozenset()

    def is_available(self) -> bool:
        return True     # Always "available" — just does nothing

    def complete(self, request: ModelRequest) -> ModelResponse:
        return ModelResponse(
            text="",
            model_id="null",
            provider="null",
            error="NullModelProvider: no model configured. "
                  "IntelligenceCore operates without an external model in P1.0.",
        )
