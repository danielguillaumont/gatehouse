"""``gatehouse learn``: propose a least-privilege policy from what the agent actually did.

    gatehouse learn --policy P [--since 14d] [--min-sessions 5] [--out P.proposed.yaml]

It reads the event log, keeps the tools that were called *and allowed*, and writes a
proposal next to the current policy with ``default_action: block`` and one rule per
used tool. It prints a diff and never touches the active policy: adopting it is a human
step (copy the file, or point ``--policy`` at it). D-060.

- exec and egress tools (``ToolRisk``) are proposed as ``require_approval``; everything
  else that was used becomes ``allow``. ``--allow-risky`` makes them ``allow`` too.
- Tools that were listed (pinned) but never called, and calls that gatehouse blocked,
  are not allowed. They're listed in comments so a reviewer sees what was left out.
- Destination domains seen on egress calls (D-057) appear as comments with a suggested
  ``when:`` condition. gatehouse doesn't log which argument held which domain, so it
  can't write the condition itself.
- Everything else in the current policy (pinning, findings, flow, classifiers, labels,
  existing block and approval rules) is kept. A learned ``allow`` never replaces a
  stricter existing rule.

The proposal is checked with the real policy loader before it's written.
"""

from __future__ import annotations

import argparse
import difflib
import json
import sys
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import yaml

from gatehouse import paths
from gatehouse.policy.names import normalize_name
from gatehouse.report import filter_events, parse_since, read_events

RISKY = {"exec", "egress"}


@dataclass
class ToolUse:
    calls: int = 0
    sessions: set[str] = field(default_factory=set[str])
    risk: str = "unknown"
    domains: set[str] = field(default_factory=set[str])
    arg_keys: set[str] = field(default_factory=set[str])
    blocked: int = 0


@dataclass
class Observed:
    used: dict[str, dict[str, ToolUse]]  # server -> tool -> use
    listed: dict[str, set[str]]  # server -> tools pinned or listed
    sessions: set[str]
    first: str
    last: str


def observe(events: list[dict[str, Any]]) -> Observed:
    used: dict[str, dict[str, ToolUse]] = defaultdict(lambda: defaultdict(ToolUse))
    listed: dict[str, set[str]] = defaultdict(set)
    sessions: set[str] = set()
    times: list[str] = []
    for e in events:
        server, tool = e.get("ServerName"), e.get("ToolName")
        if not isinstance(server, str) or not server:
            continue
        times.append(str(e.get("TimeGenerated") or ""))
        etype, action = e.get("EventType"), e.get("Action")
        if etype == "pin.created" and isinstance(tool, str):
            listed[server].add(tool)
        if etype != "tool.call" or not isinstance(tool, str):
            continue
        session = str(e.get("AgentSessionId") or "")
        sessions.add(session)
        u = used[server][tool]
        u.risk = str(e.get("ToolRisk") or u.risk)
        if action in ("allowed", "approved"):
            u.calls += 1
            u.sessions.add(session)
            details = cast(dict[str, Any], e.get("Details") or {})
            u.domains.update(str(d) for d in cast(list[Any], details.get("EgressDomains") or []))
            u.arg_keys.update(str(k) for k in cast(list[Any], e.get("ArgKeys") or []))
        else:
            u.blocked += 1
        listed[server].add(tool)
    times.sort()
    return Observed(
        {s: dict(t) for s, t in used.items()},
        dict(listed),
        sessions,
        times[0] if times else "",
        times[-1] if times else "",
    )


def glob_literal(name: str) -> str:
    """A pattern that matches exactly this name (fnmatch has no escape character)."""
    return "".join(f"[{c}]" if c in "*?[" else c for c in name)


def _q(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)  # a JSON string is a valid YAML scalar


def propose(current: dict[str, Any], obs: Observed, allow_risky: bool = False) -> str:
    """The proposed policy as YAML text, with review comments."""
    servers_cur = cast(dict[str, Any], current.get("servers") or {})
    lines = [
        "# Proposed by `gatehouse learn` from "
        f"{len(obs.sessions)} agent session(s), {obs.first[:19]} to {obs.last[:19]} UTC.",
        "# Review it, then adopt it by hand. gatehouse never switches policies itself.",
        "# Tools that weren't used are blocked by default_action.",
    ]
    rest = {k: v for k, v in current.items() if k not in ("version", "default_action", "servers")}
    lines += ["version: 1", "default_action: block"]
    if rest:
        lines += _dump(rest, "")
    lines.append("servers:")
    for server in sorted(set(obs.used) | set(servers_cur)):
        lines += _server_block(server, servers_cur.get(server), obs, allow_risky)
    return "\n".join(lines) + "\n"


def _dump(value: dict[str, Any], indent: str) -> list[str]:
    # types-pyyaml leaves safe_dump's `width` parameter partially unknown
    text: str = yaml.safe_dump(value, sort_keys=False, allow_unicode=True)  # pyright: ignore[reportUnknownMemberType]
    return [indent + ln for ln in text.rstrip().splitlines()]


def _server_block(server: str, cur_raw: Any, obs: Observed, allow_risky: bool) -> list[str]:
    cur = cast(dict[str, Any], cur_raw if isinstance(cur_raw, dict) else {})
    cur_tools = cast(dict[str, Any], cur.get("tools") or {})
    covered = {normalize_name(p) for p in cur_tools}
    rules: list[str] = []
    notes: list[str] = []
    if cur_tools:
        rules += _dump(cur_tools, "      ")  # kept as written, stricter or not
    seen: set[str] = set()
    for tool, use in sorted(obs.used.get(server, {}).items()):
        pattern = glob_literal(tool)
        norm = normalize_name(pattern)
        if use.calls == 0:
            notes.append(f"not allowed: {tool} (blocked {use.blocked}x, never allowed)")
            continue
        if norm in covered:
            continue  # an existing rule already decides this tool
        if norm in seen:
            notes.append(f"not allowed: {tool} (same normalized name as another tool)")
            continue
        seen.add(norm)
        action = "require_approval" if use.risk in RISKY and not allow_risky else "allow"
        note = f"{use.calls} call(s) in {len(use.sessions)} session(s), risk {use.risk}"
        if use.blocked:
            note += f", {use.blocked} blocked"
        rules.append(f"      {_q(pattern)}: {action}  # {note}")
        if use.domains:
            rules.append("      #   destinations seen: " + ", ".join(sorted(use.domains)[:8]))
            keys = "|".join(sorted(use.arg_keys)) or "ARG"
            doms = ", ".join(sorted(use.domains)[:8])
            rules.append(
                f"      #   to narrow it: when: {{<{keys}>: {{email_domains: [{doms}]}}}} "
                f"(or url_hosts: [...]), otherwise: require_approval"
            )
    never = sorted(obs.listed.get(server, set()) - set(obs.used.get(server, {})))
    if never:
        notes.append("listed but never called (blocked): " + ", ".join(never[:20]))
    other = {k: v for k, v in cur.items() if k != "tools"}
    if not rules and not other:
        return [f"  # {_q(server)}: nothing allowed"] + [f"  #   {n}" for n in notes]
    out = [f"  {_q(server)}:"]
    if other:
        out += _dump(other, "    ")
    if rules:
        out += ["    tools:", *rules]
    out += [f"      # {n}" for n in notes]
    return out


def validate_text(text: str) -> list[str]:
    from gatehouse.policy.loader import load_policy

    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "proposed.yaml"
        p.write_text(text, encoding="utf-8")
        load = load_policy(p)
    if load.ok:
        return []
    return [str(load.error)]


def add_parser(sub: Any) -> None:
    lp = sub.add_parser("learn", help="propose a least-privilege policy from the event log")
    lp.add_argument("--policy", type=Path, required=True, help="the current policy (not modified)")
    lp.add_argument("--events-dir", type=Path, default=None, help="default: the state dir's")
    lp.add_argument("--since", default="30d", help="how far back to learn from (default 30d)")
    lp.add_argument("--min-sessions", type=int, default=5, help="refuse with less history")
    lp.add_argument("--allow-risky", action="store_true", help="allow used exec/egress tools")
    lp.add_argument("--out", type=Path, default=None, help="default: <policy>.proposed.yaml")


def cmd_learn(args: argparse.Namespace) -> int:
    d: Path = args.events_dir or paths.default_events_dir()
    files = sorted(d.glob("*.jsonl")) if d.is_dir() else []
    try:
        since = datetime.now(UTC) - parse_since(args.since)
        current_text = args.policy.read_text(encoding="utf-8")
        current: Any = yaml.safe_load(current_text) or {}
    except (ValueError, OSError, yaml.YAMLError) as exc:
        sys.stderr.write(f"gatehouse learn: {exc}\n")
        return 2
    if not isinstance(current, dict):
        sys.stderr.write("gatehouse learn: the current policy is not a mapping\n")
        return 2
    events, _stats = read_events(files)
    obs = observe(filter_events(events, since=since))
    if len(obs.sessions) < args.min_sessions:
        sys.stderr.write(
            f"gatehouse learn: {len(obs.sessions)} agent session(s) since {args.since}, "
            f"fewer than --min-sessions {args.min_sessions}. Keep using the agent, or "
            "lower --min-sessions.\n"
        )
        return 1
    text = propose(cast(dict[str, Any], current), obs, args.allow_risky)
    problems = validate_text(text)
    if problems:
        sys.stderr.write("gatehouse learn: the proposal didn't validate (a bug):\n")
        for p in problems:
            sys.stderr.write(f"  {p}\n")
        return 1
    out: Path = args.out or args.policy.with_name(args.policy.stem + ".proposed.yaml")
    if out.resolve() == args.policy.resolve():
        sys.stderr.write("gatehouse learn: --out must not be the current policy\n")
        return 2
    out.write_text(text, encoding="utf-8")
    diff = difflib.unified_diff(
        current_text.splitlines(keepends=True),
        text.splitlines(keepends=True),
        fromfile=str(args.policy),
        tofile=str(out),
    )
    sys.stdout.writelines(diff)
    sys.stdout.write(f"\nwrote {out}. Review it; nothing was enabled.\n")
    return 0
