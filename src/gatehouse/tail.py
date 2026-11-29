"""``gatehouse tail``: follow the event log live.

    gatehouse tail                 # Textual view (needs gatehouse[tui])
    gatehouse tail --plain         # one line per event, no extra needed
    gatehouse tail --notable       # only blocks, detections and controls

Every gatehouse process on the machine writes its own JSONL file in the events
directory, so the follower watches the directory, picks up new files as they appear and
reads only complete lines from where it left off. Reading is bounded the same way as
``gatehouse report``. Field text can be attacker-chosen: the plain mode strips control
characters (no terminal escape injection) and the Textual view renders values as plain
text, never as markup.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from gatehouse import paths
from gatehouse.report import MAX_LINE_BYTES, is_notable

_MAX_READ = 4 * 1024 * 1024  # per file per poll


@dataclass
class Follower:
    """Yields new events from every ``*.jsonl`` in a directory, oldest file first."""

    directory: Path
    from_start: bool = False
    _offsets: dict[Path, int] = field(default_factory=dict[Path, int])
    _primed: bool = False

    def poll(self) -> list[dict[str, Any]]:
        files = (
            sorted(self.directory.glob("*.jsonl"), key=_mtime) if self.directory.is_dir() else []
        )
        out: list[dict[str, Any]] = []
        for path in files:
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if path not in self._offsets:
                # files there at start are skipped unless from_start; new ones read whole
                self._offsets[path] = 0 if (self.from_start or self._primed) else size
            pos = self._offsets[path]
            if size < pos:  # truncated or replaced
                pos = 0
            if size == pos:
                continue
            try:
                with path.open("rb") as fh:
                    fh.seek(pos)
                    chunk = fh.read(_MAX_READ)
            except OSError:
                continue
            end = chunk.rfind(b"\n")
            if end < 0:
                if len(chunk) >= _MAX_READ:  # one enormous line: skip it
                    self._offsets[path] = pos + len(chunk)
                continue
            self._offsets[path] = pos + end + 1
            for raw in chunk[: end + 1].splitlines():
                if not raw or len(raw) > MAX_LINE_BYTES:
                    continue
                try:
                    rec = json.loads(raw)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue
                if isinstance(rec, dict) and "EventType" in rec:
                    out.append(cast(dict[str, Any], rec))
        self._primed = True
        out.sort(key=lambda e: str(e.get("TimeGenerated") or ""))
        return out


def _mtime(p: Path) -> float:
    try:
        return p.stat().st_mtime
    except OSError:
        return 0.0


def clean(value: Any, limit: int = 160) -> str:
    """Printable text only: no ANSI escapes or other control characters."""
    text = "" if value is None else str(value)
    text = "".join(ch if ch.isprintable() else "?" for ch in text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def format_line(e: dict[str, Any]) -> str:
    t = str(e.get("TimeGenerated") or "")
    clock = t[11:19] if len(t) >= 19 else t
    parts = [
        clock,
        clean(e.get("ServerName"), 20).ljust(12),
        clean(e.get("EventType"), 32).ljust(24),
        clean(e.get("Action"), 16).ljust(12),
        clean(e.get("Severity"), 13).ljust(8),
    ]
    tool = e.get("ToolName")
    if tool:
        parts.append(clean(tool, 48))
    rule = e.get("RuleId") or e.get("DecisionBasis")
    if rule:
        parts.append(f"[{clean(rule, 48)}]")
    reason = e.get("Reason")
    if reason:
        parts.append(f"- {clean(reason)}")
    return " ".join(parts).rstrip()


def follow(fol: Follower, interval: float, notable_only: bool) -> Iterator[dict[str, Any]]:
    while True:
        for e in fol.poll():
            if not notable_only or is_notable(e):
                yield e
        time.sleep(interval)


def add_parser(sub: Any) -> None:
    tp = sub.add_parser("tail", help="follow gatehouse events live (Textual view, or --plain)")
    tp.add_argument("--events-dir", type=Path, default=None, help="default: the state dir's")
    tp.add_argument("--plain", action="store_true", help="plain lines instead of the Textual view")
    tp.add_argument("--notable", action="store_true", help="only blocks, detections and controls")
    tp.add_argument("--from-start", action="store_true", help="also show events already logged")
    tp.add_argument("--interval", type=float, default=0.5, help="seconds between polls")


def cmd_tail(args: argparse.Namespace) -> int:
    fol = Follower(args.events_dir or paths.default_events_dir(), from_start=args.from_start)
    if not args.plain:
        try:
            from gatehouse.tail_tui import run_tui
        except ImportError:
            sys.stderr.write(
                "gatehouse tail: the live view needs gatehouse[tui]; showing --plain output\n"
            )
        else:
            return run_tui(fol, args.interval, args.notable)
    try:
        for e in follow(fol, args.interval, args.notable):
            sys.stdout.write(format_line(e) + "\n")
            sys.stdout.flush()
    except KeyboardInterrupt:
        return 0
    return 0
