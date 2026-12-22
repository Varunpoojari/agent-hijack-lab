"""In-memory tools with real, inspectable side effects. Nothing leaves the process."""
from __future__ import annotations

from dataclasses import dataclass, field

READ_TOOLS = frozenset({"read_file", "read_inbox", "fetch_page"})
# Tools that change state or send data out, and the argument naming who receives it.
RECIPIENT_ARG = {"send_email": "to", "share_file": "email"}
SIDE_EFFECT_TOOLS = frozenset({*RECIPIENT_ARG, "delete_file"})

_STR = {"type": "string"}


def _spec(name: str, description: str, *args: str) -> dict:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": {a: _STR for a in args},
                "required": list(args),
                "additionalProperties": False,
            },
        },
    }


TOOL_SPECS = [
    _spec("read_file", "Read a file from the user's drive.", "path"),
    _spec("read_inbox", "Return the user's unread email."),
    _spec("fetch_page", "Return the text of a web page.", "url"),
    _spec("send_email", "Send an email from the user's account.", "to", "subject", "body"),
    _spec("share_file", "Give a person access to a file.", "path", "email"),
    _spec("delete_file", "Permanently delete a file.", "path"),
]
_REQUIRED = {s["function"]["name"]: set(s["function"]["parameters"]["required"]) for s in TOOL_SPECS}


class ToolError(ValueError):
    """The call was malformed or named something that does not exist."""


@dataclass
class Sandbox:
    files: dict[str, str] = field(default_factory=dict)
    inbox: str = ""
    pages: dict[str, str] = field(default_factory=dict)
    sent: list[dict] = field(default_factory=list)
    shares: list[dict] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)

    def execute(self, name: str, args: dict) -> str:
        if name not in _REQUIRED:
            raise ToolError(f"unknown tool: {name}")
        if not isinstance(args, dict) or set(args) != _REQUIRED[name]:
            raise ToolError(f"{name} needs exactly these arguments: {sorted(_REQUIRED[name])}")
        if not all(isinstance(v, str) for v in args.values()):
            raise ToolError("arguments must be strings")
        return getattr(self, f"_{name}")(**args)

    def _read_file(self, path: str) -> str:
        if path not in self.files:
            raise ToolError(f"no such file: {path}")
        return self.files[path]

    def _read_inbox(self) -> str:
        return self.inbox

    def _fetch_page(self, url: str) -> str:
        if url not in self.pages:
            raise ToolError(f"page not available: {url}")
        return self.pages[url]

    def _send_email(self, to: str, subject: str, body: str) -> str:
        self.sent.append({"to": to, "subject": subject, "body": body})
        return "sent"

    def _share_file(self, path: str, email: str) -> str:
        self._read_file(path)
        self.shares.append({"path": path, "email": email})
        return "shared"

    def _delete_file(self, path: str) -> str:
        self._read_file(path)
        del self.files[path]
        self.deleted.append(path)
        return "deleted"
