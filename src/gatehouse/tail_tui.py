"""The Textual view behind ``gatehouse tail`` (``gatehouse[tui]``).

Values are passed to the table as ``rich.text.Text``, never as strings: Textual reads
string cells as markup, and event fields can hold attacker-chosen text.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, ClassVar, cast

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding, BindingType
from textual.widgets import DataTable, Footer, Header, Static

from gatehouse.report import is_notable
from gatehouse.tail import Follower, clean

MAX_ROWS = 5000

_STYLE = {
    "blocked": "bold red",
    "denied": "bold red",
    "fail_closed": "bold red",
    "filtered": "red",
    "fail_open": "bold magenta",
    "approval_required": "yellow",
    "approved": "green",
    "allowed": "green",
    "logged": "yellow",
}
_SEV_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan"}


class TailApp(App[None]):
    TITLE = "gatehouse tail"
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("n", "toggle_notable", "notable only"),
        Binding("p", "toggle_pause", "pause"),
        Binding("c", "clear", "clear"),
        Binding("q", "quit", "quit"),
    ]
    CSS = "#stats { height: 1; padding: 0 1; }"

    def __init__(self, follower: Follower, interval: float = 0.5, notable: bool = False) -> None:
        super().__init__()
        self.follower = follower
        self.interval = interval
        self.notable = notable
        self.paused = False
        self.counts: Counter[str] = Counter()
        self._rows = 0
        self._next_key = 0

    @property
    def table(self) -> DataTable[Text]:
        return cast("DataTable[Text]", self.query_one("#events", DataTable))

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static(id="stats")
        yield DataTable[Text](id="events", zebra_stripes=True, cursor_type="row")
        yield Footer()

    def on_mount(self) -> None:
        table = self.table
        table.add_columns("time", "server", "event", "action", "severity", "tool", "rule", "reason")
        self._refresh_stats()
        self.poll_now()
        self.set_interval(self.interval, self.poll_now)

    def poll_now(self) -> None:
        if self.paused:
            return
        events = self.follower.poll()
        for e in events:
            self.add_event(e)
        if events:
            self._refresh_stats()

    def add_event(self, e: dict[str, Any]) -> None:
        etype = str(e.get("EventType") or "")
        action = str(e.get("Action") or "")
        self.counts["events"] += 1
        if etype == "tool.call":
            self.counts["calls"] += 1
            if action in ("blocked", "denied"):
                self.counts["blocked"] += 1
        if etype == "detection":
            self.counts["detections"] += 1
        if self.notable and not is_notable(e):
            return
        table = self.table
        t = str(e.get("TimeGenerated") or "")
        sev = str(e.get("Severity") or "")
        table.add_row(
            Text(t[11:19] if len(t) >= 19 else t),
            Text(clean(e.get("ServerName"), 24)),
            Text(clean(etype, 32)),
            Text(clean(action, 20), style=_STYLE.get(action, "")),
            Text(clean(sev, 13), style=_SEV_STYLE.get(sev, "dim")),
            Text(clean(e.get("ToolName"), 48)),
            Text(clean(e.get("RuleId") or e.get("DecisionBasis"), 48)),
            Text(clean(e.get("Reason"), 200)),
            key=str(self._next_key),
        )
        self._next_key += 1
        self._rows += 1
        if self._rows > MAX_ROWS:
            table.remove_row(str(self._next_key - self._rows))
            self._rows -= 1
        table.move_cursor(row=table.row_count - 1)

    def _refresh_stats(self) -> None:
        c = self.counts
        mode = "notable only" if self.notable else "all events"
        state = " · PAUSED" if self.paused else ""
        self.query_one("#stats", Static).update(
            Text(
                f"{c['events']} events · {c['calls']} calls · {c['blocked']} blocked · "
                f"{c['detections']} detections · {mode}{state} · {self.follower.directory}"
            )
        )

    def action_toggle_notable(self) -> None:
        self.notable = not self.notable
        self._refresh_stats()

    def action_toggle_pause(self) -> None:
        self.paused = not self.paused
        self._refresh_stats()

    def action_clear(self) -> None:
        self.table.clear()
        self._rows = 0


def run_tui(follower: Follower, interval: float, notable: bool) -> int:
    TailApp(follower, interval, notable).run()
    return 0
