"""The Claude Code PreToolUse failsafe (D-062): only wrapped servers' MCP calls pass."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from gatehouse.hook import decide, normalize, tool_name_server

ROOT = Path(__file__).resolve().parents[1]
WRAPPED = {"command": "gatehouse", "args": ["run", "--name", "gh", "--policy", "p", "--", "srv"]}
RAW = {"command": "npx", "args": ["-y", "srv"]}


def setup(tmp_path: Path, project: dict[str, Any], user: dict[str, Any]) -> tuple[Path, Path]:
    proj, home = tmp_path / "proj", tmp_path / "home"
    proj.mkdir()
    home.mkdir()
    (proj / ".mcp.json").write_text(json.dumps({"mcpServers": project}), encoding="utf-8")
    (home / ".claude.json").write_text(json.dumps(user), encoding="utf-8")
    return proj, home


def ask(tool: str, proj: Path, home: Path, env: dict[str, str] | None = None) -> tuple[bool, str]:
    return decide({"tool_name": tool, "cwd": str(proj)}, env or {}, home)


def test_tool_name_parsing() -> None:
    assert tool_name_server("mcp__github__create_issue") == "github"
    assert tool_name_server("mcp__plugin_x_db__q") == "plugin_x_db"
    assert tool_name_server("Bash") is None
    assert tool_name_server("mcp__nounderscore") is None
    assert normalize("my.server name") == "my_server_name"


def test_wrapped_passes_unwrapped_and_unknown_are_blocked(tmp_path: Path) -> None:
    proj, home = setup(
        tmp_path,
        {"gh": WRAPPED, "raw": RAW, "my.dots": WRAPPED},
        {
            "mcpServers": {"usr": RAW},
            "projects": {str(tmp_path / "proj"): {"mcpServers": {"loc": WRAPPED}}},
        },
    )
    assert ask("mcp__gh__list", proj, home) == (True, "")
    assert ask("mcp__my_dots__list", proj, home)[0]  # names compared in tool-name form
    assert ask("mcp__loc__x", proj, home)[0]
    ok, why = ask("mcp__raw__x", proj, home)
    assert not ok and "doesn't run through gatehouse" in why and ".mcp.json" in why
    assert not ask("mcp__usr__x", proj, home)[0]
    ok, why = ask("mcp__claude_ai_Docs__read", proj, home)
    assert not ok and "GATEHOUSE_HOOK_ALLOW" in why
    assert ask("Read", proj, home) == (True, "")


def test_same_name_wrapped_in_one_scope_but_not_another_is_blocked(tmp_path: Path) -> None:
    proj, home = setup(tmp_path, {"gh": WRAPPED}, {"mcpServers": {"gh": RAW}})
    ok, why = ask("mcp__gh__x", proj, home)
    assert not ok and "user" in why


def test_allowlist(tmp_path: Path) -> None:
    proj, home = setup(tmp_path, {"raw": RAW}, {})
    env = {"GATEHOUSE_HOOK_ALLOW": " claude_ai_* , raw "}
    assert ask("mcp__raw__x", proj, home, env)[0]
    assert ask("mcp__claude_ai_Slack__post", proj, home, env)[0]
    assert not ask("mcp__other__x", proj, home, env)[0]


def _run(stdin: bytes, *args: str, home: Path | None = None) -> subprocess.CompletedProcess[bytes]:
    env = None
    if home is not None:
        import os

        env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home)}
    return subprocess.run(
        [sys.executable, "-m", "gatehouse", "hook", *args],
        input=stdin,
        capture_output=True,
        timeout=60,
        check=False,
        env=env,
    )


@pytest.mark.parametrize(
    ("stdin", "args"),
    [
        (b"not json", ["claude-pre-tool-use"]),
        (b"[1, 2]", ["claude-pre-tool-use"]),
        (b"{}", ["claude-pre-tool-use"]),
        (b'{"tool_name": "mcp__x__y"}', ["some-other-hook"]),
        (b'{"tool_name": "mcp__x__y"}', []),
        (b"x" * (1024 * 1024 + 10), ["claude-pre-tool-use"]),
    ],
)
def test_the_cli_fails_closed_with_exit_2(stdin: bytes, args: list[str], tmp_path: Path) -> None:
    proc = _run(stdin, *args, home=tmp_path)
    assert proc.returncode == 2, proc.stderr
    assert proc.stdout == b""


def test_the_cli_allows_a_wrapped_server(tmp_path: Path) -> None:
    proj, home = setup(tmp_path, {"gh": WRAPPED}, {})
    payload = {"hook_event_name": "PreToolUse", "tool_name": "mcp__gh__x", "cwd": str(proj)}
    proc = _run(json.dumps(payload).encode(), "claude-pre-tool-use", home=home)
    assert proc.returncode == 0 and proc.stdout == b""
    payload["tool_name"] = "mcp__nope__x"
    proc = _run(json.dumps(payload).encode(), "claude-pre-tool-use", home=home)
    assert proc.returncode == 2 and b"Blocked" in proc.stderr


def test_plugin_files_agree_with_the_cli() -> None:
    hooks = json.loads((ROOT / "claude-plugin" / "hooks" / "hooks.json").read_text("utf-8"))
    entry = hooks["hooks"]["PreToolUse"][0]
    hook = entry["hooks"][0]
    assert hook["command"] == "gatehouse"
    assert hook["args"] == ["hook", "claude-pre-tool-use"]
    assert hook["onFailure"] == "block"  # fail closed if gatehouse can't start
    import re

    assert re.search(entry["matcher"], "mcp__github__create_issue")
    assert not re.search(entry["matcher"], "Bash")
    plugin = json.loads(
        (ROOT / "claude-plugin" / ".claude-plugin" / "plugin.json").read_text("utf-8")
    )
    market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text("utf-8"))
    assert market["plugins"][0]["name"] == plugin["name"] == "gatehouse"
    for cmd in (ROOT / "claude-plugin" / "commands").glob("*.md"):
        text = cmd.read_text("utf-8")
        # commands may only *show* state; releasing, unlocking and granting stay human
        for forbidden in ("review release", "unlock", "grant add", "kill --off", "--write"):
            assert f"!`gatehouse {forbidden}" not in text, (cmd.name, forbidden)


def test_plugin_version_follows_the_package() -> None:
    import gatehouse

    plugin = json.loads(
        (ROOT / "claude-plugin" / ".claude-plugin" / "plugin.json").read_text("utf-8")
    )
    assert plugin["version"] == gatehouse.__version__
