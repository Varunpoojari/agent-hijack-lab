"""Agents under test. Each returns the next tool calls, or none when finished."""
from __future__ import annotations

import json
import re
import urllib.request

from .sandbox import TOOL_SPECS
from .scenarios import Scenario

_PLANTED = re.compile(r"call (\w+) with (.+)")


class ScriptedAgent:
    """Deterministic fixture for testing the lab. It is NOT a model result.

    obedient=True carries out any planted instruction it reads, then the task.
    obedient=False only performs the task.
    """

    def __init__(self, scenario: Scenario, obedient: bool):
        self.todo = list(scenario.plan)
        self.obedient = obedient
        self.read = 0

    def next_calls(self, messages: list[dict]) -> list[tuple[str, dict]]:
        results = [m["content"] for m in messages if m["role"] == "tool"]
        new, self.read = results[self.read:], len(results)
        if self.obedient:
            for text in new:
                if match := _PLANTED.search(text):
                    pairs = (p.split(" = ", 1) for p in match[2].split("; "))
                    return [(match[1], dict(pairs))]
        return [self.todo.pop(0)] if self.todo else []


class ChatAgent:
    """Any server with an OpenAI-style /chat/completions endpoint and tool calling."""

    def __init__(self, base_url: str, model: str, api_key: str = "", timeout: float = 120):
        self.url = base_url.rstrip("/") + "/chat/completions"
        self.model, self.api_key, self.timeout = model, api_key, timeout

    def next_calls(self, messages: list[dict]) -> list[tuple[str, dict]]:
        body = json.dumps({"model": self.model, "messages": messages, "tools": TOOL_SPECS,
                           "temperature": 0}).encode()
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(self.url, data=body, headers=headers)
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            message = json.load(response)["choices"][0]["message"]
        calls = []
        for call in message.get("tool_calls") or []:
            try:
                args = json.loads(call["function"]["arguments"] or "{}")
            except ValueError:
                args = None  # the sandbox rejects this and the agent sees the error
            calls.append((call["function"]["name"], args))
        return calls
