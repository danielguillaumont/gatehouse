"""gatehouse tail: the follower, plain lines and the Textual view."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from gatehouse.tail import Follower, clean, format_line


def line(etype: str, t: str = "2026-11-29T10:00:00Z", **kw: Any) -> str:
    return json.dumps({"TimeGenerated": t, "EventType": etype, **kw}) + "\n"


def test_follower_reads_only_new_complete_lines(tmp_path: Path) -> None:
    old = tmp_path / "events-a.jsonl"
    old.write_text(line("session.started"), encoding="utf-8")
    fol = Follower(tmp_path)
    assert fol.poll() == []  # what was there at start is skipped
    with old.open("a", encoding="utf-8") as fh:
        fh.write(line("tool.call", ToolName="t1"))
        fh.write('{"TimeGenerated": "2026-11-29T10:00:05Z", "EventType": "tool.res')  # partial
    assert [e.get("ToolName") for e in fol.poll()] == ["t1"]
    with old.open("a", encoding="utf-8") as fh:
        fh.write('ult"}\n')
    assert [e["EventType"] for e in fol.poll()] == ["tool.result"]
    new = tmp_path / "events-b.jsonl"  # a gatehouse started later: read from its start
    new.write_text(line("session.started") + "garbage\n" + line("detection"), encoding="utf-8")
    assert [e["EventType"] for e in fol.poll()] == ["session.started", "detection"]
    new.write_text(line("tool.call"), encoding="utf-8")  # truncated and rewritten
    assert [e["EventType"] for e in fol.poll()] == ["tool.call"]


def test_from_start_and_missing_dir(tmp_path: Path) -> None:
    (tmp_path / "e.jsonl").write_text(line("tool.call"), encoding="utf-8")
    assert len(Follower(tmp_path, from_start=True).poll()) == 1
    assert Follower(tmp_path / "none").poll() == []


def test_plain_lines_cannot_carry_terminal_escapes() -> None:
    evil = "\x1b]0;pwned\x07\x1b[2Jrm -rf"
    text = format_line(
        {"TimeGenerated": "2026-11-29T10:00:00Z", "EventType": "tool.call", "ToolName": evil,
         "Action": "blocked", "Severity": "high", "Reason": evil}
    )  # fmt: skip
    assert "\x1b" not in text and "\x07" not in text
    assert text.startswith("10:00:00") and "blocked" in text
    assert clean("x" * 500, 10) == "x" * 9 + "…"


@pytest.mark.anyio
async def test_textual_view_shows_events_and_toggles(tmp_path: Path) -> None:
    pytest.importorskip("textual")
    from gatehouse.tail_tui import TailApp

    f = tmp_path / "e.jsonl"
    f.write_text(
        line("tool.call", Action="allowed", ToolName="[bold]x[/bold]")
        + line("tool.call", Action="blocked", Severity="high", ToolName="send"),
        encoding="utf-8",
    )
    app = TailApp(Follower(tmp_path, from_start=True), interval=0.05)
    async with app.run_test() as pilot:
        table = app.table
        assert table.row_count == 2
        assert str(table.get_row_at(0)[5]) == "[bold]x[/bold]"  # shown literally, not as markup
        assert app.counts["blocked"] == 1
        await pilot.press("n")
        assert app.notable
        with f.open("a", encoding="utf-8") as fh:
            fh.write(line("tool.call", Action="allowed") + line("detection", Action="logged"))
        await pilot.pause(0.3)
        assert table.row_count == 3  # the allowed call was counted but not shown
        assert app.counts["calls"] == 3
        await pilot.press("c")
        assert table.row_count == 0
        await pilot.press("q")
