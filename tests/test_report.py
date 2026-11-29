"""gatehouse report: offline HTML incident replay."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from gatehouse.cli import main
from gatehouse.report import (
    MAX_LINE_BYTES,
    filter_events,
    parse_since,
    read_events,
    render_report,
    summarize,
)

SAMPLE = Path(__file__).resolve().parents[1] / "detections" / "sample_data" / "events.jsonl"


def ev(t: str, session: str, etype: str, **kw: Any) -> dict[str, Any]:
    return {"TimeGenerated": t, "AgentSessionId": session, "EventType": etype, **kw}


def test_hostile_values_are_escaped_and_nothing_can_run() -> None:
    evil = "<script>alert(1)</script><img src=x onerror=alert(2)>\"'"
    events = [
        ev("2026-11-29T10:00:00Z", "s1", "tool.call", ToolName=evil, ServerName=evil,
           Action="blocked", Severity="high", Reason=evil, Details={"k": evil}),
    ]  # fmt: skip
    page = render_report(events, title=evil)
    assert "<script" not in page.lower()
    assert "<img" not in page.lower()
    assert "&lt;img src=x onerror=alert(2)&gt;" in page  # shown as text
    assert "default-src 'none'" in page
    assert re.search(r"<(link|iframe|object|embed|form)\b", page) is None


def test_sessions_with_findings_come_first_by_severity() -> None:
    events = [
        ev("2026-11-29T10:00:00Z", "quiet", "tool.call", Action="allowed"),
        ev("2026-11-29T10:00:01Z", "medium", "detection", Action="logged", Severity="medium"),
        ev("2026-11-29T09:00:00Z", "high", "tool.call", Action="blocked", Severity="high"),
    ]
    assert [s.session_id for s in summarize(events)] == ["high", "medium", "quiet"]


def test_filters() -> None:
    now = datetime.now(UTC)
    old = (now - timedelta(days=3)).isoformat()
    new = now.isoformat()
    events = [ev(old, "a", "tool.call"), ev(new, "a", "tool.call"), ev(new, "b", "tool.call")]
    assert len(filter_events(events, since=now - parse_since("24h"))) == 2
    assert len(filter_events(events, session="a")) == 2
    with pytest.raises(ValueError):
        parse_since("1 week")


def test_read_is_bounded_and_tolerant(tmp_path: Path) -> None:
    f = tmp_path / "e.jsonl"
    good = json.dumps(ev("2026-11-29T10:00:00Z", "s", "tool.call"))
    f.write_text(
        "\n".join([good, "not json", "[1]", '{"x": 1}', "x" * (MAX_LINE_BYTES + 1), good]) + "\n",
        encoding="utf-8",
    )
    events, stats = read_events([f])
    assert len(events) == 2 and stats.skipped_lines == 4 and not stats.truncated


def test_report_on_the_sample_data(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "r.html"
    assert main(["report", "--file", str(SAMPLE), "--out", str(out)]) == 0
    page = out.read_text(encoding="utf-8")
    assert "Sessions with findings" in page
    assert "eval-flow.polite-web-injection-to-email" in page
    assert "<script" not in page.lower()
    assert "wrote" in capsys.readouterr().out
    assert main(["report", "--file", str(SAMPLE), "--session", "nope", "--out", str(out)]) == 0
    assert "None: nothing was blocked" in out.read_text(encoding="utf-8")


def test_report_without_events(tmp_path: Path) -> None:
    assert main(["report", "--events-dir", str(tmp_path / "missing")]) == 1
