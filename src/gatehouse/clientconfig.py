"""MCP client configuration files: where they live and how gatehouse wraps them.

Pure functions only (no file I/O), so ``gatehouse init`` can show a plan before it
writes anything, and the transform is tested without touching a real config.

Formats, checked against each client's documentation on 2026-11-29 (D-059):

- Claude Code: ``.mcp.json`` in the project (project scope) and ``~/.claude.json``
  (user scope at the top level, local scope under ``projects.<path>``), key
  ``mcpServers``.
- Cursor: ``.cursor/mcp.json`` in the project and ``~/.cursor/mcp.json``, key
  ``mcpServers``.
- VS Code: ``.vscode/mcp.json`` in the workspace (key ``servers``), and the Copilot
  harness's ``~/.copilot/mcp-config.json`` (or ``$COPILOT_HOME/mcp-config.json``) and
  workspace ``.mcp.json`` (key ``mcpServers``; the same file Claude Code reads).

A stdio entry has ``command`` (and optionally ``args``, ``env``, ``cwd``, ``envFile``,
``type: stdio``). A remote entry has ``url`` and can't be wrapped by rewriting the
config, because ``gatehouse serve`` has to run as its own process; it's reported.
"""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePath
from typing import Any, Literal, cast

Client = Literal["claude-code", "cursor", "vscode"]
CLIENTS: tuple[Client, ...] = ("claude-code", "cursor", "vscode")


@dataclass(frozen=True)
class ConfigSection:
    """One place in one file that holds a server map."""

    client: Client
    path: Path
    key_path: tuple[str, ...]  # e.g. ("mcpServers",) or ("projects", "/repo", "mcpServers")
    scope: str  # project | user | local

    @property
    def label(self) -> str:
        return f"{self.client} ({self.scope}) {self.path} :: {'.'.join(self.key_path)}"


def candidate_files(
    project: Path, home: Path, env: Mapping[str, str], clients: Sequence[Client] = CLIENTS
) -> list[tuple[Client, Path, str]]:
    """Every config file the selected clients may read, as (client, path, scope).

    ``~/.claude.json`` is listed once; :func:`sections` finds its user and local
    sections. The project ``.mcp.json`` belongs to Claude Code and to the Copilot
    harness, so it is listed under Claude Code only, to be wrapped once.
    """
    out: list[tuple[Client, Path, str]] = []
    if "claude-code" in clients:
        out.append(("claude-code", project / ".mcp.json", "project"))
        out.append(("claude-code", home / ".claude.json", "user"))
    if "cursor" in clients:
        out.append(("cursor", project / ".cursor" / "mcp.json", "project"))
        out.append(("cursor", home / ".cursor" / "mcp.json", "user"))
    if "vscode" in clients:
        out.append(("vscode", project / ".vscode" / "mcp.json", "project"))
        copilot = Path(env["COPILOT_HOME"]) if env.get("COPILOT_HOME") else home / ".copilot"
        out.append(("vscode", copilot / "mcp-config.json", "user"))
        if "claude-code" not in clients:
            out.append(("vscode", project / ".mcp.json", "project"))
    return out


def sections(
    client: Client, path: Path, scope: str, doc: Mapping[str, Any], project: Path
) -> list[ConfigSection]:
    """The server maps inside one parsed file."""
    found: list[ConfigSection] = []
    if client == "vscode" and path.parent.name == ".vscode":
        if isinstance(doc.get("servers"), dict):
            found.append(ConfigSection(client, path, ("servers",), scope))
        return found
    if isinstance(doc.get("mcpServers"), dict):
        found.append(ConfigSection(client, path, ("mcpServers",), scope))
    if client == "claude-code" and path.name == ".claude.json":
        projects = doc.get("projects")
        if isinstance(projects, dict):
            for key, value in cast(dict[str, Any], projects).items():
                if _same_dir(key, project) and isinstance(value, dict):
                    entry = cast(dict[str, Any], value)
                    if isinstance(entry.get("mcpServers"), dict):
                        found.append(
                            ConfigSection(client, path, ("projects", key, "mcpServers"), "local")
                        )
    return found


def _same_dir(key: str, project: Path) -> bool:
    def norm(p: str) -> str:
        s = os.path.normcase(os.path.normpath(p))
        return s.rstrip("\\/")

    return norm(key) == norm(str(project))


def get_section(doc: Mapping[str, Any], key_path: Sequence[str]) -> dict[str, Any]:
    node: Any = doc
    for k in key_path:
        node = cast(Mapping[str, Any], node)[k]
    return cast(dict[str, Any], node)


# --- wrapping -------------------------------------------------------------------------


@dataclass(frozen=True)
class WrapSettings:
    gatehouse: tuple[str, ...]  # how to start gatehouse, e.g. ("/usr/bin/gatehouse",)
    policy: str
    extra_args: tuple[str, ...] = ()


@dataclass(frozen=True)
class Outcome:
    name: str
    status: Literal["wrapped", "already", "remote", "invalid", "unwrapped", "not-wrapped"]
    detail: str = ""


@dataclass
class SectionPlan:
    section: ConfigSection
    servers: dict[str, Any]  # the new server map
    outcomes: list[Outcome] = field(default_factory=list[Outcome])

    @property
    def changed(self) -> bool:
        return any(o.status in ("wrapped", "unwrapped") for o in self.outcomes)


def _argv(entry: Mapping[str, Any]) -> list[str] | None:
    command = entry.get("command")
    if not isinstance(command, str) or not command:
        return None
    args = entry.get("args", [])
    if not isinstance(args, list) or not all(isinstance(a, str) for a in cast(list[Any], args)):
        return None
    return [command, *cast(list[str], args)]


def _is_gatehouse(token: str) -> bool:
    stem = PurePath(token.replace("\\", "/")).name.lower()
    return stem in ("gatehouse", "gatehouse.exe", "gatehouse.cmd")


def wrapped_split(argv: Sequence[str]) -> tuple[list[str], list[str]] | None:
    """If argv runs ``gatehouse run ... -- CMD``, return (gatehouse part, CMD)."""
    for i, tok in enumerate(argv):
        is_module = tok == "gatehouse" and i > 0 and argv[i - 1] == "-m"
        if (_is_gatehouse(tok) or is_module) and i + 1 < len(argv) and argv[i + 1] == "run":
            rest = list(argv[i + 2 :])
            if "--" in rest:
                j = rest.index("--")
                return list(argv[: i + 2]) + rest[:j], rest[j + 1 :]
            return None
    return None


def wrap_servers(
    section: ConfigSection, servers: Mapping[str, Any], ws: WrapSettings
) -> SectionPlan:
    new: dict[str, Any] = {}
    plan = SectionPlan(section, new)
    for name, raw in servers.items():
        if not isinstance(raw, dict):
            new[name] = raw
            plan.outcomes.append(Outcome(name, "invalid", "entry is not an object"))
            continue
        entry = dict(cast(dict[str, Any], raw))
        new[name] = entry
        argv = _argv(entry)
        kind = entry.get("type")
        if argv is None:
            if isinstance(entry.get("url"), str):
                plan.outcomes.append(
                    Outcome(name, "remote", f"run `gatehouse serve --upstream {entry['url']}`")
                )
            else:
                plan.outcomes.append(Outcome(name, "invalid", "no command or url"))
            continue
        if kind not in (None, "stdio"):
            plan.outcomes.append(Outcome(name, "invalid", f"unknown type {kind!r}"))
            continue
        if wrapped_split(argv) is not None:
            plan.outcomes.append(Outcome(name, "already"))
            continue
        wrapper = [
            *ws.gatehouse,
            "run",
            "--name",
            name,
            "--policy",
            ws.policy,
            *ws.extra_args,
            "--",
            *argv,
        ]
        entry["command"] = wrapper[0]
        entry["args"] = wrapper[1:]
        plan.outcomes.append(Outcome(name, "wrapped", " ".join(argv)[:120]))
    return plan


def unwrap_servers(section: ConfigSection, servers: Mapping[str, Any]) -> SectionPlan:
    """The inverse of :func:`wrap_servers`, for configs edited since ``init``."""
    new: dict[str, Any] = {}
    plan = SectionPlan(section, new)
    for name, raw in servers.items():
        new[name] = raw
        if not isinstance(raw, dict):
            continue
        entry = dict(cast(dict[str, Any], raw))
        argv = _argv(entry)
        split = wrapped_split(argv) if argv else None
        if split is None or not split[1]:
            plan.outcomes.append(Outcome(name, "not-wrapped"))
            continue
        inner = split[1]
        entry["command"] = inner[0]
        if len(inner) > 1:
            entry["args"] = inner[1:]
        else:
            entry.pop("args", None)
        new[name] = entry
        plan.outcomes.append(Outcome(name, "unwrapped"))
    return plan


def replace_section(
    doc: Mapping[str, Any], key_path: Sequence[str], servers: dict[str, Any]
) -> dict[str, Any]:
    """A copy of doc with the server map at key_path replaced; key order kept."""
    out = dict(doc)
    if len(key_path) == 1:
        out[key_path[0]] = servers
        return out
    head = key_path[0]
    out[head] = replace_section(cast(Mapping[str, Any], doc[head]), key_path[1:], servers)
    return out


STARTER_POLICY = """\
# Written by `gatehouse init`. An observe-first starting point, not a final policy:
# every call is allowed, but each server's tools are pinned on first listing (TOFU),
# so a later change to a tool definition (a rug pull) hides that tool, and the content
# detectors still block secrets, injections and destructive commands.
#
# Next: use your agent for a while, then run `gatehouse learn` to get a least-privilege
# policy proposal (default_action: block plus the tools you actually used) to review.
# Reference: docs/policy.md
version: 1
default_action: allow
pinning: tofu
"""
