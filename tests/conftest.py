"""Shared test helpers and fake Gemini client stubs."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class FakeFunctionCall:
    name: str
    args: dict[str, Any] = field(default_factory=dict)
    id: str = "fc-1"


@dataclass
class FakePart:
    text: str | None = None
    function_call: FakeFunctionCall | None = None
    thought: bool = False


@dataclass
class FakeContent:
    role: str = "model"
    parts: list[FakePart] = field(default_factory=list)


@dataclass
class FakeCandidate:
    content: FakeContent


@dataclass
class FakeResponse:
    candidates: list[FakeCandidate]


class ScriptedGeminiClient:
    """Deterministic fake Gemini client returning scripted multi-turn responses."""

    def __init__(self, responses: list[FakeResponse | Exception]) -> None:
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []
        self.models = self

    def generate_content(self, *, model: str, contents: list[Any], config: Any) -> FakeResponse:
        self.calls.append({"model": model, "contents": list(contents), "config": config})
        if not self._responses:
            raise RuntimeError("No scripted Gemini responses remaining.")
        nxt = self._responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt
