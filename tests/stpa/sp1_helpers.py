"""A scripted LLM client for deterministic scenario-stage tests."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from unittest.mock import MagicMock

from asago_scenario_generator.stpa.infra.llm import LLMResult


@dataclass
class MockCall:
    """A recorded LLM call."""

    system_prompt: str
    user_prompt: str
    response_format: type | None
    temperature: float | None
    max_completion_tokens: int | None


class MockLLMClient:
    """A mock LLM client.

    Returns canned responses from a queue or a map keyed by response_format.
    Records every call for inspection.
    """

    def __init__(
        self,
        base_url: str = "http://test:8080",
        model: str = "test-model",
        temperature: float = 0.4,
    ) -> None:
        self.base_url = base_url
        self.model = model
        self.temperature = temperature
        self.max_completion_tokens = None
        self.calls: list[MockCall] = []
        self._response_queue: list[Any] = []
        self._response_map: dict[type, Any] = {}
        self._invalid_response_types: set[type] = set()
        self._exception_response_types: dict[type, Exception] = {}

    def set_invalid_response_for(self, model_class: type) -> None:
        """Return an obviously invalid response for a type."""
        self._invalid_response_types.add(model_class)

    def set_exception_for(self, model_class: type, exc: Exception) -> None:
        """Raise *exc* when called for *model_class*."""
        self._exception_response_types[model_class] = exc

    @property
    def _client(self) -> Any:
        return MagicMock()

    def set_response_queue(self, responses: list[Any]) -> None:
        """Set a FIFO queue of responses to return in order."""
        self._response_queue = list(responses)

    def set_response_for(self, model_class: type, response: Any) -> None:
        """Set a response for a response_format type; a list is served FIFO."""
        if isinstance(response, list):
            self._response_map[model_class] = list(response)
        else:
            self._response_map[model_class] = response

    def complete(
        self,
        system_prompt: str,
        user_prompt: str,
        response_format: type | None = None,
        max_completion_tokens: int | None = None,
        temperature: float | None = None,
    ) -> LLMResult:
        self.calls.append(
            MockCall(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                response_format=response_format,
                temperature=temperature,
                max_completion_tokens=max_completion_tokens,
            )
        )
        exception = self._compatible_value(
            response_format, self._exception_response_types
        )
        if exception is not None:
            raise exception
        content = self._configured_content(response_format)
        if isinstance(content, BaseException):
            raise content
        return LLMResult(
            content=content,
            prompt_tokens=100,
            completion_tokens=50,
            duration_ms=5000,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
        )

    def _configured_content(self, response_format: type | None) -> Any:
        if self._response_queue:
            return self._response_queue.pop(0)
        if self._compatible_type(response_format, self._invalid_response_types):
            return "THIS_IS_NOT_VALID_JSON{{{"
        mapped = self._compatible_value(response_format, self._response_map)
        if mapped is not None:
            if isinstance(mapped, list):
                return mapped.pop(0) if mapped else None
            return mapped
        if response_format is None and None in self._response_map:
            return self._response_map[None]
        return None

    @staticmethod
    def _compatible_type(model_class: type | None, configured: set[type]) -> bool:
        return bool(
            model_class
            and any(issubclass(model_class, candidate) for candidate in configured)
        )

    @classmethod
    def _compatible_value(
        cls, model_class: type | None, configured: dict[type, Any]
    ) -> Any:
        if model_class in configured:
            return configured[model_class]
        return next(
            (
                value
                for candidate, value in configured.items()
                if isinstance(candidate, type)
                and cls._compatible_type(model_class, {candidate})
            ),
            None,
        )

    @property
    def call_count(self) -> int:
        return len(self.calls)
