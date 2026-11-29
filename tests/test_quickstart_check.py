"""The README quick start parses, and stays runnable in Windows PowerShell 5.1."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("qs", ROOT / "scripts" / "check_quickstart.py")
assert _spec and _spec.loader
qs: Any = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(qs)


def test_quick_start_blocks_parse() -> None:
    text = qs.section((ROOT / "README.md").read_text(encoding="utf-8"), "## Quick start")
    found = qs.blocks(text)
    first = qs.commands(found[0][1])
    assert first[0].startswith("git clone ") and first[1] == "cd gatehouse"
    assert any(" gatehouse run " in f" {line} " for line in first)
    assert any(info == "yaml" for info, _ in found)
    assert any(" gatehouse serve " in f" {line} " for _, b in found for line in qs.commands(b))


def test_readme_commands_avoid_and_and() -> None:
    """`&&` is a parse error in Windows PowerShell 5.1, the default Windows shell."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for info, body in qs.blocks(readme):
        if info in ("", "sh", "bash", "console", "powershell"):
            for line in qs.commands(body):
                assert "&&" not in line, line


def test_comments_are_stripped() -> None:
    assert qs.commands("# x\nuv sync\nuv run a      # note\n\n") == ["uv sync", "uv run a"]
