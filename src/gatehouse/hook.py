"""``gatehouse hook claude-pre-tool-use``: Claude Code PreToolUse hook (D-062).

The failsafe for a server someone adds by hand: an MCP tool call is allowed only if the
server's Claude Code config entry runs through ``gatehouse run``, or the server is
listed in ``GATEHOUSE_HOOK_ALLOW`` (comma-separated, globs allowed). Everything else is
refused with exit code 2, which Claude Code treats as a block and shows the reason to
the model. Exit 2 is also the answer to unreadable input: Claude Code lets a call
through on any other non-zero exit, so this command never fails any other way. The
plugin's hooks.json also sets ``onFailure: block`` for the case where gatehouse can't
start at all.

Config sources, as Claude Code stores them: ``.mcp.json`` in the project (the hook
input's ``cwd``, or ``$CLAUDE_PROJECT_DIR``), and ``~/.claude.json`` (user scope at the
top level, local scope under ``projects.<path>``). Claude Code turns characters other
than ``[A-Za-z0-9_-]`` in a server name into ``_`` in tool names, so names are compared
in that form.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, cast

from gatehouse.clientconfig import wrapped_split

MAX_INPUT = 1024 * 1024
ALLOW_ENV = "GATEHOUSE_HOOK_ALLOW"


def tool_name_server(tool_name: str) -> str | None:
    """``mcp__<server>__<tool>`` -> server (as it appears in the tool name)."""
    if not tool_name.startswith("mcp__"):
        return None
    rest = tool_name[len("mcp__") :]
    server, sep, _tool = rest.partition("__")
    return server if sep and server else None


def normalize(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", name)


def _load(path: Path) -> dict[str, Any]:
    try:
        doc = json.loads(path.read_bytes().decode("utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return cast(dict[str, Any], doc) if isinstance(doc, dict) else {}


def _servers(doc: dict[str, Any]) -> dict[str, Any]:
    servers = doc.get("mcpServers")
    return cast(dict[str, Any], servers) if isinstance(servers, dict) else {}


def find_entries(server: str, project: Path, home: Path) -> list[tuple[str, dict[str, Any]]]:
    """Every config entry whose normalized name matches, with where it came from."""
    found: list[tuple[str, dict[str, Any]]] = []
    sources: list[tuple[str, dict[str, Any]]] = [
        (".mcp.json", _servers(_load(project / ".mcp.json")))
    ]
    user = _load(home / ".claude.json")
    sources.append(("~/.claude.json (user)", _servers(user)))
    projects = user.get("projects")
    if isinstance(projects, dict):
        for key, value in cast(dict[str, Any], projects).items():
            if isinstance(value, dict) and _same_dir(key, project):
                sources.append(("~/.claude.json (local)", _servers(cast(dict[str, Any], value))))
    for label, servers in sources:
        for name, entry in servers.items():
            if normalize(name) == server and isinstance(entry, dict):
                found.append((label, cast(dict[str, Any], entry)))
    return found


def _same_dir(a: str, b: Path) -> bool:
    def norm(p: str) -> str:
        return os.path.normcase(os.path.normpath(p)).rstrip("\\/")

    return norm(a) == norm(str(b))


def is_wrapped(entry: dict[str, Any]) -> bool:
    command = entry.get("command")
    args = entry.get("args", [])
    if not isinstance(command, str) or not isinstance(args, list):
        return False
    argv = [command, *(str(a) for a in cast(list[Any], args))]
    split = wrapped_split(argv)
    return split is not None and bool(split[1])


def allowlisted(server: str, env: dict[str, str]) -> bool:
    patterns = [p.strip() for p in env.get(ALLOW_ENV, "").split(",") if p.strip()]
    return any(
        fnmatch.fnmatchcase(server, normalize(p)) or fnmatch.fnmatchcase(server, p)
        for p in patterns
    )


def decide(payload: dict[str, Any], env: dict[str, str], home: Path) -> tuple[bool, str]:
    tool_name = payload.get("tool_name")
    if not isinstance(tool_name, str):
        return False, "gatehouse hook: no tool_name in the hook input"
    server = tool_name_server(tool_name)
    if server is None:
        return True, ""  # not an MCP tool; the matcher shouldn't send these
    if allowlisted(server, env):
        return True, ""
    cwd = payload.get("cwd")
    project = (
        Path(str(cwd)) if isinstance(cwd, str) and cwd else Path(env.get("CLAUDE_PROJECT_DIR", "."))
    )
    entries = find_entries(server, project, home)
    hint = (
        f"Wrap it with `gatehouse init --write` and restart Claude Code, or, if it must run "
        f"unwrapped, add it to {ALLOW_ENV}."
    )
    if not entries:
        return False, (
            f"gatehouse: MCP server {server!r} isn't in .mcp.json or ~/.claude.json, so "
            f"gatehouse can't tell whether it is wrapped (plugin, connector or managed "
            f"servers can't be). Blocked. If it's trusted, add it to {ALLOW_ENV}."
        )
    unwrapped = [label for label, entry in entries if not is_wrapped(entry)]
    if unwrapped:
        return False, (
            f"gatehouse: MCP server {server!r} ({', '.join(unwrapped)}) doesn't run through "
            f"gatehouse, so its calls aren't inspected or logged. Blocked. {hint}"
        )
    return True, ""


def cmd_hook(args: Any) -> int:
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT + 1)
        if len(raw) > MAX_INPUT:
            raise ValueError("hook input too large")
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("hook input is not an object")
        ok, reason = decide(cast(dict[str, Any], payload), dict(os.environ), Path.home())
    except Exception as exc:  # any failure must still be exit 2 (fail closed)
        ok, reason = (
            False,
            f"gatehouse hook: couldn't read the hook input ({type(exc).__name__}). Blocked.",
        )
    if ok:
        return 0
    sys.stderr.write(reason + "\n")
    return 2


def add_parser(sub: Any) -> None:
    hp = sub.add_parser("hook", help="client hooks (Claude Code PreToolUse failsafe)")
    hp.add_argument("hook_name", choices=["claude-pre-tool-use"])
