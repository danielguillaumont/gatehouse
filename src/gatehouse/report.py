"""``gatehouse report``: a single-file, offline HTML incident replay from the JSONL log.

    gatehouse report [--events-dir DIR | --file F ...] [--session ID] [--since 24h]
                     [--out gatehouse-report.html]

The page has no JavaScript and loads nothing: its Content-Security-Policy is
``default-src 'none'`` plus inline styles. Event fields can carry text an attacker chose
(tool names, server-reported names, reasons quoting a server), so every value is
HTML-escaped, and even an escaping mistake couldn't run a script. Events are already
redacted when they're written, so the report shows nothing the log doesn't.

Reading is bounded: lines over 256 KiB are skipped, and at most 200,000 events are read
(newest files first). ``render_report`` is a pure function of the events.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

from gatehouse import __version__, paths

MAX_LINE_BYTES = 256 * 1024
MAX_EVENTS = 200_000

_SEV_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_NOTABLE_ACTIONS = {
    "blocked",
    "denied",
    "filtered",
    "fail_closed",
    "fail_open",
    "approval_required",
}
_NOTABLE_TYPES = {
    "detection",
    "flow.rule_of_two",
    "flow.provenance_match",
    "response.quarantined",
    "control.kill_switch",
    "control.circuit_breaker",
    "control.signal",
    "policy.tampered",
    "policy.load_failed",
    "gatehouse.fail_open",
    "auth.denied",
    "approval.requested",
}
# Shown in the timeline; the rest (pins, listings, lifecycle) only in the counts.
_TIMELINE_TYPES = _NOTABLE_TYPES | {
    "tool.call",
    "tool.result",
    "tools.list_changed",
    "approval.granted",
    "approval.denied",
    "response.released",
    "classifier.verdict",
    "server_request.input_required",
    "server.request",
    "gatehouse.internal_error",
    "protocol.invalid_frame",
}


@dataclass(frozen=True)
class ReadStats:
    files: int
    events: int
    skipped_lines: int
    truncated: bool


def read_events(files: Sequence[Path]) -> tuple[list[dict[str, Any]], ReadStats]:
    events: list[dict[str, Any]] = []
    skipped = 0
    truncated = False
    for path in sorted(files, key=lambda p: p.stat().st_mtime, reverse=True):
        with path.open("rb") as fh:
            for raw in fh:
                if len(raw) > MAX_LINE_BYTES:
                    skipped += 1
                    continue
                try:
                    rec = json.loads(raw)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    skipped += 1
                    continue
                if not isinstance(rec, dict) or "EventType" not in rec:
                    skipped += 1
                    continue
                events.append(cast(dict[str, Any], rec))
                if len(events) >= MAX_EVENTS:
                    truncated = True
                    break
        if truncated:
            break
    return events, ReadStats(len(files), len(events), skipped, truncated)


def _time(e: dict[str, Any]) -> str:
    return str(e.get("TimeGenerated") or "")


def _parse_time(s: str) -> datetime | None:
    try:
        t = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def parse_since(text: str) -> timedelta:
    m = re.fullmatch(r"(\d{1,5})([mhd])", text.strip())
    if not m:
        raise ValueError("--since takes a number and m, h or d, e.g. 30m, 24h, 7d")
    n, unit = int(m.group(1)), m.group(2)
    return timedelta(minutes=n) if unit == "m" else timedelta(hours=n if unit == "h" else n * 24)


def filter_events(
    events: Iterable[dict[str, Any]],
    *,
    session: str | None = None,
    since: datetime | None = None,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for e in events:
        if session is not None and e.get("AgentSessionId") != session:
            continue
        if since is not None:
            t = _parse_time(_time(e))
            if t is None or t < since:
                continue
        out.append(e)
    return out


def is_notable(e: dict[str, Any]) -> bool:
    return e.get("EventType") in _NOTABLE_TYPES or e.get("Action") in _NOTABLE_ACTIONS


def _sev(e: dict[str, Any]) -> int:
    return _SEV_RANK.get(str(e.get("Severity") or "informational"), 0)


@dataclass
class SessionSummary:
    session_id: str
    events: list[dict[str, Any]]

    @property
    def notable(self) -> list[dict[str, Any]]:
        return [e for e in self.events if is_notable(e)]

    @property
    def max_severity(self) -> int:
        return max((_sev(e) for e in self.notable), default=0)

    @property
    def servers(self) -> list[str]:
        return sorted({str(e.get("ServerName") or "") for e in self.events} - {""})

    def count(self, event_type: str, actions: set[str] | None = None) -> int:
        return sum(
            1
            for e in self.events
            if e.get("EventType") == event_type and (actions is None or e.get("Action") in actions)
        )


def summarize(events: Sequence[dict[str, Any]]) -> list[SessionSummary]:
    by: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in events:
        by[str(e.get("AgentSessionId") or "(none)")].append(e)
    sessions = [SessionSummary(k, sorted(v, key=_time)) for k, v in by.items()]
    # incidents first (by severity, then most recent), then quiet sessions
    sessions.sort(key=lambda s: _time(s.events[-1]), reverse=True)
    sessions.sort(key=lambda s: (bool(s.notable), s.max_severity), reverse=True)
    return sessions


# --- HTML -----------------------------------------------------------------------------

_SEV_NAMES = {v: k for k, v in _SEV_RANK.items()}

_CSS = """
:root{--bg:#fbfbfa;--fg:#1d1d1b;--muted:#6b6b66;--line:#e3e2dd;--card:#fff;
--crit:#9d1c1c;--high:#c2410c;--med:#a16207;--low:#2f6f9f;--ok:#2e7d4f;--chip:#f0efea}
@media (prefers-color-scheme:dark){:root{--bg:#161615;--fg:#e9e8e3;--muted:#9c9b95;
--line:#2f2e2b;--card:#1e1e1c;--crit:#f07171;--high:#f59e5b;--med:#e3b341;--low:#7cb7e8;
--ok:#6fcf97;--chip:#2a2926}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:32px 0 8px}
.muted{color:var(--muted)}.mono{font-family:ui-monospace,Consolas,monospace;font-size:12.5px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:8px;margin:16px 0}
.tile{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.tile b{display:block;font-size:20px}
details.s{background:var(--card);border:1px solid var(--line);border-radius:8px;margin:8px 0}
details.s>summary{cursor:pointer;padding:10px 12px;list-style:none;display:flex;gap:10px;
flex-wrap:wrap;align-items:baseline}
details.s>summary::-webkit-details-marker{display:none}
details.s[open]>summary{border-bottom:1px solid var(--line)}
.sev{font-weight:600;font-size:12px;padding:1px 8px;border-radius:10px;background:var(--chip)}
.sev4{color:var(--crit)}.sev3{color:var(--high)}.sev2{color:var(--med)}.sev1{color:var(--low)}
.sev0{color:var(--muted)}
.wrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;min-width:720px}
th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--muted);font-weight:600}
tr.n td{background:color-mix(in srgb,var(--high) 7%,transparent)}
.act-blocked,.act-denied,.act-fail_closed,.act-filtered{color:var(--high);font-weight:600}
.act-allowed,.act-approved{color:var(--ok)}
details.d summary{cursor:pointer;color:var(--muted);font-size:12px}
pre{margin:4px 0;white-space:pre-wrap;word-break:break-word}
footer{margin-top:40px;font-size:12px;color:var(--muted)}
"""


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _sev_chip(rank: int) -> str:
    return f'<span class="sev sev{rank}">{_e(_SEV_NAMES[rank])}</span>'


def _row(e: dict[str, Any]) -> str:
    t = _time(e)
    clock = t[11:23] if len(t) >= 23 else t
    action = str(e.get("Action") or "")
    what = e.get("RuleId") or e.get("DecisionBasis") or ""
    if e.get("DetectorId"):
        what = f"{e.get('DetectorId')}/{e.get('RuleId') or ''}"
    extra = {
        k: e.get(k)
        for k in ("MatchSummary", "Location", "PolicyRule", "ArgKeys", "Mitre", "Owasp")
        if e.get(k)
    }
    details = cast(dict[str, Any], e.get("Details") or {})
    if details:
        extra["Details"] = details
    more = ""
    if extra:
        more = (
            '<details class="d"><summary>fields</summary><pre class="mono">'
            + _e(json.dumps(extra, indent=1, ensure_ascii=False, default=str)[:4000])
            + "</pre></details>"
        )
    cls = ' class="n"' if is_notable(e) else ""
    return (
        f"<tr{cls}><td class='mono' title='{_e(t)}'>{_e(clock)}</td>"
        f"<td>{_e(e.get('ServerName'))}</td><td class='mono'>{_e(e.get('EventType'))}</td>"
        f"<td class='mono'>{_e(e.get('ToolName'))}</td>"
        f"<td class='act-{_e(action)}'>{_e(action)}</td><td>{_sev_chip(_sev(e))}</td>"
        f"<td>{_e(e.get('Reason'))}<div class='mono muted'>{_e(what)}</div>{more}</td></tr>"
    )


def _session_html(s: SessionSummary, open_: bool) -> str:
    calls = s.count("tool.call")
    blocked = s.count("tool.call", {"blocked", "denied"})
    detections = s.count("detection")
    first, last = _time(s.events[0]), _time(s.events[-1])
    timeline = [e for e in s.events if e.get("EventType") in _TIMELINE_TYPES or is_notable(e)]
    rows = "".join(_row(e) for e in timeline[:2000])
    if len(timeline) > 2000:
        rows += f"<tr><td colspan=7 class='muted'>{len(timeline) - 2000} more not shown</td></tr>"
    first_hit = next((e for e in s.notable), None)
    lead = ""
    if first_hit is not None:
        lead = (
            f"<p>First finding at <span class='mono'>{_e(_time(first_hit))}</span>: "
            f"{_e(first_hit.get('EventType'))} on {_e(first_hit.get('ServerName'))}"
            + (f" ({_e(first_hit.get('ToolName'))})" if first_hit.get("ToolName") else "")
            + f" &mdash; {_e(first_hit.get('Reason') or first_hit.get('RuleId') or '')}</p>"
        )
    principal = next(
        (
            cast(dict[str, Any], e.get("Details") or {}).get("Principal")
            for e in s.events
            if cast(dict[str, Any], e.get("Details") or {}).get("Principal")
        ),
        None,
    )
    meta = f"{_e(', '.join(s.servers))} · {_e(first[:19])} → {_e(last[11:19])}"
    if principal:
        meta += f" · principal {_e(principal)}"
    return (
        f"<details class='s'{' open' if open_ else ''}><summary>"
        f"{_sev_chip(s.max_severity) if s.notable else '<span class=sev>quiet</span>'}"
        f"<b class='mono'>{_e(s.session_id)}</b>"
        f"<span class='muted'>{meta}</span>"
        f"<span>{calls} calls, {blocked} blocked, {detections} detections</span></summary>"
        f"<div style='padding:4px 12px 12px'>{lead}<div class='wrap'><table><thead><tr>"
        "<th>time (UTC)</th><th>server</th><th>event</th><th>tool</th><th>action</th>"
        "<th>severity</th><th>reason / rule</th></tr></thead><tbody>"
        f"{rows}</tbody></table></div></div></details>"
    )


def render_report(
    events: Sequence[dict[str, Any]], *, title: str = "gatehouse incident report", note: str = ""
) -> str:
    sessions = summarize(events)
    incidents = [s for s in sessions if s.notable]
    quiet = [s for s in sessions if not s.notable]
    types = Counter(str(e.get("EventType")) for e in events)
    calls = types["tool.call"]
    blocked = sum(
        1
        for e in events
        if e.get("EventType") == "tool.call" and e.get("Action") in ("blocked", "denied")
    )
    span = ""
    if events:
        times = sorted(_time(e) for e in events)
        span = f"{times[0][:19]} → {times[-1][:19]} UTC"
    tiles = "".join(
        f"<div class='tile'><b>{v}</b><span class='muted'>{_e(k)}</span></div>"
        for k, v in (
            ("agent sessions", len(sessions)),
            ("sessions with findings", len(incidents)),
            ("tool calls", calls),
            ("blocked calls", blocked),
            ("detections", types["detection"]),
            ("Rule-of-Two events", types["flow.rule_of_two"]),
        )
    )
    body = [
        f"<h1>{_e(title)}</h1>",
        f"<div class='muted'>{_e(span)}{(' · ' + _e(note)) if note else ''}</div>",
        f"<div class='tiles'>{tiles}</div>",
        f"<h2>Sessions with findings ({len(incidents)})</h2>",
    ]
    if not incidents:
        body.append("<p class='muted'>None: nothing was blocked or detected.</p>")
    body += [_session_html(s, open_=i < 3) for i, s in enumerate(incidents)]
    if quiet:
        body.append(f"<h2>Quiet sessions ({len(quiet)})</h2>")
        body += [_session_html(s, open_=False) for s in quiet[:200]]
    body.append(
        "<footer>Generated by gatehouse "
        f"{_e(__version__)}. Arguments and results are never logged: values are masked or "
        "HMAC fingerprints. This file loads nothing and runs no script.</footer>"
    )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; "
        "style-src 'unsafe-inline'; img-src 'none'; form-action 'none'; base-uri 'none'\">"
        "<meta name='referrer' content='no-referrer'>"
        f"<title>{_e(title)}</title><style>{_CSS}</style></head><body><main>"
        + "".join(body)
        + "</main></body></html>\n"
    )


# --- CLI ------------------------------------------------------------------------------


def add_parser(sub: Any) -> None:
    rp = sub.add_parser("report", help="write an offline HTML incident report from the event log")
    rp.add_argument("--events-dir", type=Path, default=None, help="default: the state dir's")
    rp.add_argument(
        "--file", type=Path, action="append", default=[], help="JSONL file (repeatable)"
    )
    rp.add_argument("--session", default=None, help="only this AgentSessionId")
    rp.add_argument("--since", default=None, help="only events this recent, e.g. 30m, 24h, 7d")
    rp.add_argument("--out", type=Path, default=Path("gatehouse-report.html"))
    rp.add_argument("--title", default="gatehouse incident report")


def cmd_report(args: argparse.Namespace) -> int:
    files: list[Path] = list(args.file)
    if not files:
        d: Path = args.events_dir or paths.default_events_dir()
        files = sorted(d.glob("*.jsonl")) if d.is_dir() else []
    if not files:
        sys.stderr.write("gatehouse report: no event files found\n")
        return 1
    try:
        since = datetime.now(UTC) - parse_since(args.since) if args.since else None
    except ValueError as exc:
        sys.stderr.write(f"gatehouse report: {exc}\n")
        return 2
    events, stats = read_events(files)
    events = filter_events(events, session=args.session, since=since)
    note = f"{stats.files} file(s), {len(events)} event(s)"
    if stats.skipped_lines:
        note += f", {stats.skipped_lines} unreadable line(s) skipped"
    if stats.truncated:
        note += f", stopped at {MAX_EVENTS} events"
    args.out.write_text(render_report(events, title=args.title, note=note), encoding="utf-8")
    sys.stdout.write(f"wrote {args.out} ({note})\n")
    return 0
