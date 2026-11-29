"""gatehouse init: find client configs, wrap stdio servers, back up, restore (D-059)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from gatehouse.cli import main
from gatehouse.client import StdioClient
from gatehouse.clientconfig import (
    ConfigSection,
    WrapSettings,
    candidate_files,
    sections,
    unwrap_servers,
    wrap_servers,
    wrapped_split,
)

SERVER = Path(__file__).resolve().parents[1] / "demo" / "weather_server.py"
WS = WrapSettings(gatehouse=("/opt/gh/gatehouse",), policy="/p/policy.yaml")
SEC = ConfigSection("claude-code", Path(".mcp.json"), ("mcpServers",), "project")


@pytest.fixture
def fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("COPILOT_HOME", raising=False)
    return home


def _write(path: Path, doc: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def test_wrap_keeps_every_other_field_and_is_idempotent() -> None:
    servers = {
        "gh": {"command": "npx", "args": ["-y", "srv"], "env": {"T": "${env:T}"}, "cwd": "x"},
        "remote": {"type": "http", "url": "https://mcp.example/mcp"},
        "bad": {"type": "ws", "command": "x"},
    }
    plan = wrap_servers(SEC, servers, WS)
    gh = plan.servers["gh"]
    assert gh["command"] == "/opt/gh/gatehouse"
    assert gh["args"] == [
        "run", "--name", "gh", "--policy", "/p/policy.yaml", "--", "npx", "-y", "srv",
    ]  # fmt: skip
    assert gh["env"] == {"T": "${env:T}"} and gh["cwd"] == "x"
    assert plan.servers["remote"] == servers["remote"]
    assert {o.name: o.status for o in plan.outcomes} == {
        "gh": "wrapped",
        "remote": "remote",
        "bad": "invalid",
    }
    assert servers["gh"]["command"] == "npx"  # the input isn't mutated
    again = wrap_servers(SEC, plan.servers, WS)
    assert [o.status for o in again.outcomes if o.name == "gh"] == ["already"]
    assert not again.changed


def test_unwrap_is_the_inverse_of_wrap() -> None:
    servers = {"a": {"command": "uvx", "args": ["srv"]}, "b": {"command": "srv"}}
    wrapped = wrap_servers(SEC, servers, WS).servers
    assert unwrap_servers(SEC, wrapped).servers == servers


@pytest.mark.parametrize(
    "argv",
    [
        ["gatehouse", "run", "--name", "a", "--policy", "p", "--", "srv"],
        ["C:\\tools\\gatehouse.exe", "run", "--name", "a", "--", "srv"],
        ["/venv/bin/python", "-m", "gatehouse", "run", "--name", "a", "--", "srv"],
        ["uvx", "gatehouse", "run", "--name", "a", "--", "srv"],
    ],
)
def test_recognises_existing_wrappers(argv: list[str]) -> None:
    split = wrapped_split(argv)
    assert split is not None and split[1] == ["srv"]


def test_a_server_named_gatehouse_is_not_a_wrapper() -> None:
    assert wrapped_split(["npx", "gatehouse-docs-server"]) is None
    assert wrapped_split(["gatehouse", "serve", "--upstream", "u"]) is None


def test_candidate_files_and_sections(tmp_path: Path) -> None:
    project, home = tmp_path / "repo", tmp_path / "home"
    files = candidate_files(project, home, {"COPILOT_HOME": str(tmp_path / "cop")})
    assert (("vscode", tmp_path / "cop" / "mcp-config.json", "user")) in files
    assert sum(1 for _c, p, _s in files if p == project / ".mcp.json") == 1
    doc = {
        "mcpServers": {"u": {"command": "x"}},
        "projects": {str(project): {"mcpServers": {"l": {"command": "y"}}}, "/other": {}},
    }
    found = sections("claude-code", home / ".claude.json", "user", doc, project)
    assert [s.key_path for s in found] == [
        ("mcpServers",),
        ("projects", str(project), "mcpServers"),
    ]
    vs = sections("vscode", project / ".vscode" / "mcp.json", "project", {"servers": {}}, project)
    assert [s.key_path for s in vs] == [("servers",)]


def test_init_dry_run_changes_nothing(
    tmp_path: Path, fake_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = tmp_path / "repo" / ".mcp.json"
    _write(cfg, {"mcpServers": {"w": {"command": "srv"}}})
    before = cfg.read_bytes()
    assert main(["init", "--project", str(tmp_path / "repo")]) == 0
    out = capsys.readouterr().out
    assert "wrapped     w" in out and "pass --write" in out
    assert cfg.read_bytes() == before


def test_init_write_restore_and_unwrap(
    tmp_path: Path, fake_home: Path, isolated_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    mcp = repo / ".mcp.json"
    cursor = fake_home / ".cursor" / "mcp.json"
    vscode = repo / ".vscode" / "mcp.json"
    _write(mcp, {"mcpServers": {"w": {"command": "srv", "args": ["--x"]}}, "other": 1})
    _write(cursor, {"mcpServers": {"c": {"command": "csrv"}, "r": {"url": "https://h/mcp"}}})
    vscode.parent.mkdir(parents=True)
    vscode.write_text('{\n  // a comment\n  "servers": {}\n}\n', encoding="utf-8")
    originals = {p: p.read_bytes() for p in (mcp, cursor)}

    args = ["init", "--project", str(repo), "--gatehouse-command", "gatehouse"]
    assert main([*args, "--write"]) == 0
    out = capsys.readouterr().out
    assert "not plain JSON" in out  # JSONC is left alone, never rewritten
    assert "remote      r" in out
    policy = isolated_home / "policy.yaml"
    assert "default_action: allow" in policy.read_text(encoding="utf-8")
    doc = json.loads(mcp.read_text(encoding="utf-8"))
    assert doc["other"] == 1
    assert doc["mcpServers"]["w"]["args"][-3:] == ["--", "srv", "--x"]
    assert str(policy) in doc["mcpServers"]["w"]["args"]
    backups = list((isolated_home / "backups").iterdir())
    assert len(backups) == 1 and (backups[0] / "manifest.json").is_file()

    assert main([*args, "--write"]) == 0  # idempotent
    assert "Nothing to change." in capsys.readouterr().out

    assert main(["init", "--restore"]) == 0
    assert {p: p.read_bytes() for p in originals} == originals

    # wrap again, edit by hand, then restore is refused but unwrap keeps the edit
    assert main([*args, "--write"]) == 0
    doc = json.loads(mcp.read_text(encoding="utf-8"))
    doc["mcpServers"]["new"] = {"command": "added-later"}
    _write(mcp, doc)
    capsys.readouterr()
    assert main(["init", "--restore"]) == 1
    assert "changed after gatehouse wrote it" in capsys.readouterr().err
    assert main(["init", "--project", str(repo), "--unwrap", "--write"]) == 0
    doc = json.loads(mcp.read_text(encoding="utf-8"))
    assert doc["mcpServers"]["w"] == {"command": "srv", "args": ["--x"]}
    assert doc["mcpServers"]["new"] == {"command": "added-later"}


def test_init_preserves_crlf_and_tab_indent(tmp_path: Path, fake_home: Path) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_bytes(b'{\r\n\t"mcpServers": {\r\n\t\t"w": {"command": "srv"}\r\n\t}\r\n}\r\n')
    assert main(["init", "--project", str(tmp_path), "--write"]) == 0
    raw = cfg.read_bytes()
    assert b'\r\n\t"mcpServers"' in raw and b"\n\n" not in raw.replace(b"\r\n", b"")


@pytest.mark.integration
def test_a_wrapped_entry_starts_and_proxies(tmp_path: Path, fake_home: Path) -> None:
    """The rewritten entry is a working MCP server: start it the way a client would."""
    cfg = tmp_path / ".mcp.json"
    _write(cfg, {"mcpServers": {"weather": {"command": sys.executable, "args": [str(SERVER)]}}})
    gh = (
        f'"{sys.executable}" -m gatehouse'
        if sys.platform == "win32"
        else f"{sys.executable} -m gatehouse"
    )
    assert main(["init", "--project", str(tmp_path), "--gatehouse-command", gh, "--write"]) == 0
    entry = json.loads(cfg.read_text(encoding="utf-8"))["mcpServers"]["weather"]
    assert entry["command"] == sys.executable
    with StdioClient([entry["command"], *entry["args"]], timeout=30) as client:
        client.initialize(client_name="init-test")
        names = {t["name"] for t in client.list_tools()}
    assert names == {"get_forecast", "list_cities"}
