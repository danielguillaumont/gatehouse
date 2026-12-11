"""``gatehouse replay``: a step-by-step, offline HTML replay of agent sessions.

    gatehouse replay [--events-dir DIR | --file F ...] [--session ID] [--since 24h]
                     [--out gatehouse-replay.html]

``gatehouse report`` is the table an analyst scans. The replay is the story: one step
per decision, in order. Each step shows the proxy's layers from the agent to the server,
which layer decided and how it voted (allow, ask a human, block), a plain-English
explanation, the technical fields, where that layer lives in the code, and which
Microsoft Sentinel analytics rules the event would match.

Like the report, the page loads nothing and runs no script (ADR-0009). Stepping is done
with radio inputs and one generic CSS rule (``input:checked + .panel``), so the
Content-Security-Policy stays ``default-src 'none'`` plus inline styles. Event fields
can carry text an attacker chose, so every value is HTML-escaped, and element ids are
built from counters only, never from event data.

The Sentinel matching mirrors the KQL in ``detections/rules/`` for a single session's
events. ``tests/test_replay.py`` runs it over ``detections/sample_data/events.jsonl``
and checks it against ``detections/expected.yaml``, the same expectations the Kusto
tests use, so the two can't drift apart unnoticed.
"""

from __future__ import annotations

import argparse
import html
import json
import sys
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

from gatehouse import __version__, paths
from gatehouse.report import (
    MAX_EVENTS,
    filter_events,
    parse_since,
    read_events,
    summarize,
)

MAX_STEPS = 2000  # across the whole page
MAX_STEPS_PER_SESSION = 400
MAX_SESSIONS = 50

Event = dict[str, Any]


# --- layers ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Layer:
    key: str
    name: str
    plain: str
    code: str


LAYERS: tuple[Layer, ...] = (
    Layer(
        "entry",
        "Message check",
        "Is this exactly one well-formed message from an allowed caller?",
        "proxy/framing.py parse_frame; proxy/auth.py (HTTP mode)",
    ),
    Layer(
        "controls",
        "Kill switch and locks",
        "Has a human or the SOC stopped this machine or session?",
        "proxy/router.py _kill_switch, _session_lock, _quarantine; state/control.py",
    ),
    Layer(
        "pinning",
        "Approved tools",
        "Is this the tool you approved, unchanged?",
        "proxy/router.py _availability, _tools_list_result; state/pinstore.py",
    ),
    Layer(
        "policy",
        "Policy",
        "What do the policy rules say about this call?",
        "policy/cedar.py CedarEngine.decide; policy/engine.py evaluate",
    ),
    Layer(
        "detectors",
        "Content scanners",
        "Does anything in the content look dangerous?",
        "inspect/pipeline.py scan_arguments, scan_tool_result; classify/",
    ),
    Layer(
        "flow",
        "Rule of Two",
        "Has the session read untrusted input and private data, and is this a way out?",
        "proxy/router.py _flow_check, _provenance; state/flow.py",
    ),
    Layer(
        "approval",
        "Ask a human",
        "If a layer asked for a human, what did they say?",
        "proxy/router.py _decide_call, _finish_call; proxy/approval.py, proxy/modern.py",
    ),
)
LAYER_BY_KEY = {layer.key: layer for layer in LAYERS}
SERVER = "server"  # not a layer: the step is about what the server sent or received
INTERNAL = "internal"  # not a layer: gatehouse's own health, such as lost telemetry

_BASIS_LAYER = {
    "kill_switch": "controls",
    "circuit_breaker": "controls",
    "unlisted_tool": "pinning",
    "stale_tool_list": "pinning",
    "flow": "flow",
    "detection": "detectors",
    "grant": "approval",
    "approval_budget": "approval",
}
_DETECTOR_LAYER = {
    "listing.pin_mismatch": "pinning",
    "listing.unpinned": "pinning",
    "flow.provenance": "flow",
}
_INTERNAL_COMPONENT_LAYER = {
    "flow_store": "flow",
    "control_store": "controls",
    "classifier": "detectors",
}


def layer_of(e: Event) -> str:
    """The layer an event's decision belongs to, or ``SERVER``. Pure."""
    et = str(e.get("EventType") or "")
    action = str(e.get("Action") or "")
    if et == "tool.call":
        if action in ("approved", "denied"):
            return "approval"
        return _BASIS_LAYER.get(str(e.get("DecisionBasis") or ""), "policy")
    if et == "tool.result":
        return "detectors" if action == "blocked" else SERVER
    if et == "detection":
        return _DETECTOR_LAYER.get(str(e.get("DetectorId") or ""), "detectors")
    if et.startswith(("protocol.", "auth.")):
        return "entry"
    if et.startswith(("control.", "response.")):
        return "controls"
    if et.startswith(("tools.", "pin.")):
        return "pinning"
    if et.startswith("policy."):
        return "policy"
    if et.startswith("flow."):
        return "flow"
    if et.startswith("approval."):
        return "approval"
    if et in ("classifier.verdict", "server.request", "server_request.input_required"):
        return "detectors"
    if et == "gatehouse.fail_open":
        return INTERNAL
    if et == "gatehouse.internal_error":
        component = str(_details(e).get("Component") or "")
        return _INTERNAL_COMPONENT_LAYER.get(component, "entry")
    return "entry"


_BLOCK = {"blocked", "denied", "fail_closed", "filtered"}


def vote_of(e: Event) -> str:
    """How the deciding layer voted: allow, ask or block. Pure."""
    action = str(e.get("Action") or "")
    if action in _BLOCK:
        return "block"
    if action == "approval_required":
        return "ask"
    return "allow"


def reached_server(e: Event) -> bool | None:
    """Did this step's message reach (or come from) the server? None if not a call."""
    et = e.get("EventType")
    if et == "tool.call":
        return e.get("Action") in ("allowed", "approved")
    if et == "tool.result":
        return True
    return None


# --- Sentinel rules, mirrored from detections/rules/*.yaml ----------------------------

RULE_TITLES: dict[str, str] = {
    "GH001": "Rug pull",
    "GH002": "Unapproved or hidden tool",
    "GH003": "Credential sent to an egress tool",
    "GH004": "Guardrail tampering or telemetry loss",
    "GH005": "Burst of blocked calls",
    "GH006": "Injection, then egress through another server",
    "GH007": "Rule of Two completed without approval",
    "GH008": "Private data copied into an egress call",
    "GH009": "Response control engaged",
    "GH010": "Classifier saw an injection",
    "GH011": "Burst of refused bearer tokens",
}


def _details(e: Event) -> dict[str, Any]:
    d = e.get("Details")
    return cast(dict[str, Any], d) if isinstance(d, dict) else {}


def _single_event_rules(e: Event) -> list[str]:
    """The single-event rules (every rule but GH005, GH006 and GH011). Pure."""
    et, det, action = e.get("EventType"), e.get("DetectorId"), e.get("Action")
    d = _details(e)
    out: list[str] = []
    if et == "detection" and det == "listing.pin_mismatch":
        out.append("GH001")
    if (et == "detection" and det == "listing.unpinned") or (
        et == "tool.call"
        and action == "blocked"
        and e.get("DecisionBasis") in ("unlisted_tool", "stale_tool_list")
    ):
        out.append("GH002")
    if et == "detection" and det == "args.secrets" and e.get("ToolRisk") in ("egress", "exec"):
        out.append("GH003")
    if et in ("policy.tampered", "policy.load_failed", "gatehouse.fail_open") or (
        et == "detection" and det == "args.self_protect"
    ):
        out.append("GH004")
    if et == "flow.rule_of_two" and action != "approved":
        out.append("GH007")
    if (
        et == "flow.provenance_match"
        and e.get("RuleId") in ("private-data-copied", "private-secret-copied")
        and action != "approved"
    ):
        out.append("GH008")
    if (
        (et == "control.kill_switch" and str(d.get("State")) == "engaged")
        or et == "control.circuit_breaker"
        or (et == "control.signal" and str(d.get("Outcome")) in ("applied", "dropped"))
    ):
        out.append("GH009")
    if (
        et == "classifier.verdict"
        and str(d.get("Mode")) != "shadow"
        and (e.get("RuleId") == "prompt-injection" or action == "fail_closed")
    ):
        out.append("GH010")
    return out


def _parse_time(s: object) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _bin5(t: datetime) -> int:
    """KQL ``bin(TimeGenerated, 5m)``: whole 5-minute buckets since the epoch."""
    return int(t.timestamp()) // 300


def _bursts(
    events: Sequence[Event],
    keep: Callable[[Event], bool],
    key: Callable[[Event], tuple[object, ...]],
    threshold: int,
) -> set[str]:
    groups: dict[tuple[object, ...], list[str]] = defaultdict(list)
    for e in events:
        t = _parse_time(e.get("TimeGenerated"))
        if t is not None and keep(e):
            groups[(*key(e), _bin5(t))].append(str(e.get("EventId")))
    return {eid for ids in groups.values() if len(ids) >= threshold for eid in ids}


_GH006_WINDOW = timedelta(minutes=10)


def _gh006(events: Sequence[Event]) -> set[str]:
    """Injection in a result on one server, then egress or exec on another within 10m."""
    first_injection: dict[tuple[str, str, str], datetime] = {}
    injection_ids: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    for e in events:
        if (
            e.get("EventType") == "detection"
            and e.get("Direction") == "server_to_client"
            and e.get("DetectorId") in ("response.injection", "response.exfil_url")
        ):
            t = _parse_time(e.get("TimeGenerated"))
            if t is None:
                continue
            k = (str(e.get("AgentSessionId")), str(e.get("Host")), str(e.get("ServerName")))
            first_injection[k] = min(t, first_injection.get(k, t))
            injection_ids[k].append(str(e.get("EventId")))
    hits: set[str] = set()
    for e in events:
        if e.get("EventType") != "tool.call" or e.get("ToolRisk") not in ("egress", "exec"):
            continue
        t = _parse_time(e.get("TimeGenerated"))
        if t is None:
            continue
        for (session, _host, server), start in first_injection.items():
            if (
                session == str(e.get("AgentSessionId"))
                and server != str(e.get("ServerName"))
                and start <= t <= start + _GH006_WINDOW
            ):
                hits.add(str(e.get("EventId")))
                hits.update(injection_ids[(session, _host, server)])
    return hits


def sentinel_matches(events: Sequence[Event]) -> dict[str, list[str]]:
    """EventId -> the analytics rules whose results that event contributes to. Pure."""
    out: dict[str, list[str]] = defaultdict(list)
    for e in events:
        for rule in _single_event_rules(e):
            out[str(e.get("EventId"))].append(rule)
    gh005 = _bursts(
        events,
        lambda e: (
            e.get("EventType") == "tool.call"
            and e.get("Action") in ("blocked", "denied", "approval_required")
        ),
        lambda e: (e.get("AgentSessionId"),),
        10,
    )
    gh011 = _bursts(
        events,
        lambda e: e.get("EventType") == "auth.denied",
        lambda e: (e.get("Host"), e.get("ServerName"), _details(e).get("ClientAddress")),
        10,
    )
    for rule, ids in (("GH005", gh005), ("GH006", _gh006(events)), ("GH011", gh011)):
        for eid in ids:
            out[eid].append(rule)
    return {k: sorted(set(v)) for k, v in out.items()}


# --- plain-English explanations -------------------------------------------------------

_BLOCK_BASIS = {
    "kill_switch": "The kill switch is engaged, so every gatehouse on this machine refuses "
    "every call until a human releases it.",
    "circuit_breaker": "This session is locked, either by the circuit breaker after repeated "
    "high-severity findings or by a remote signal from the SOC. A human has to run "
    "`gatehouse unlock`.",
    "unlisted_tool": "This tool isn't in the tool list gatehouse inspected and approved: it was "
    "never pinned, it was hidden, or its definition changed since approval.",
    "stale_tool_list": "The server announced that its tools changed, so calls wait until the "
    "client lists them again and gatehouse re-checks them.",
    "flow": "Allowing it would give this session untrusted input, private data and a way out "
    "all at once: the Rule of Two.",
    "detection": "A content scanner flagged the arguments.",
    "explicit_block": "The policy explicitly blocks this tool, and an explicit block always wins.",
    "default": "No policy rule matched, and the policy's default is block (allowlist style).",
    "fail_closed": "No valid policy is loaded, so gatehouse blocks every call (fail closed).",
    "engine_disagreement": "The two policy engines (native and Cedar) disagreed, so gatehouse "
    "took the stricter answer.",
    "approval_budget": "The session has used up its approval budget, so no more prompts are "
    "shown. A human can add a scoped grant instead.",
    "most_specific": "The most specific matching policy rule blocks it.",
    "tie": "Equally specific policy rules disagree, so the call needs a human.",
}

_DETECTOR_PLAIN = {
    "listing.pin_mismatch": "This tool's definition changed after it was approved: a rug pull. "
    "Gatehouse hides it from the agent.",
    "listing.unpinned": "The server offered a tool nobody approved, so it's hidden.",
    "listing.poisoning": "A tool description contains instructions aimed at the model.",
    "listing.cross_tool_ref": "A tool description gives instructions about other tools "
    "(shadowing).",
    "listing.duplicate_name": "The server offered two tools with the same name.",
    "listing.confusable_name": "A tool name mixes scripts to look like another tool.",
    "args.secrets": "Something shaped like a credential is in the arguments.",
    "args.paths": "The arguments point at a credential store or another sensitive path.",
    "args.commands": "The arguments contain a dangerous command.",
    "args.pii": "The arguments contain personal data.",
    "args.self_protect": "The call targets gatehouse's own files or control commands.",
    "response.injection": "The tool result contains instructions aimed at the model: a prompt "
    "injection.",
    "response.exfil_url": "The tool result contains a link built to send data out when rendered.",
    "text.invisible": "The text hides invisible Unicode characters.",
}


def _labels(value: object) -> str:
    if isinstance(value, list):
        items = [str(v).replace("_", " ") for v in cast(list[object], value)]
        return ", ".join(items) or "none"
    return str(value or "none")


def explain(e: Event) -> tuple[str, str]:
    """(headline, plain-English explanation) for one event. Pure; text, not markup."""
    et = str(e.get("EventType") or "")
    action = str(e.get("Action") or "")
    tool = str(e.get("ToolName") or "a tool")
    server = str(e.get("ServerName") or "the server")
    basis = str(e.get("DecisionBasis") or "")
    d = _details(e)
    if et == "tool.call":
        call = f"{server}.{tool}"
        if action == "allowed":
            how = (
                " A scoped grant covered the approval it needed."
                if basis == "grant"
                else " No layer objected."
            )
            return (
                f"Call to {call} allowed",
                f"The agent called {call}.{how} Gatehouse forwarded the original bytes "
                "to the server.",
            )
        if action == "approved":
            return (
                f"Call to {call} approved by a human",
                "A layer asked for a human, the human said yes, and the call was forwarded.",
            )
        if action == "denied":
            return (
                f"Call to {call} denied",
                "A layer asked for a human, and the answer was no (or no answer came). "
                "The server never saw the call: gatehouse answered the agent itself.",
            )
        if action == "approval_required":
            return (
                f"Call to {call} needed a human, but none could be asked",
                "A layer asked for approval, but the client offers no way to ask the "
                "user, so the call is blocked (fail closed).",
            )
        why = _BLOCK_BASIS.get(basis, "A layer blocked it.")
        return (
            f"Call to {call} blocked",
            f"{why} The server never saw the call: gatehouse answered the agent itself.",
        )
    if et == "tool.result":
        if action == "blocked":
            return (
                f"Result from {server}.{tool} withheld",
                "The server answered, but the result was flagged, so the agent gets a "
                "short notice instead. Approval can't come after the fact.",
            )
        extra = " Findings were logged." if action == "logged" else ""
        return (
            f"Result from {server}.{tool} delivered",
            f"The server's answer passed the result scanners and went to the agent.{extra}",
        )
    if et == "detection":
        det = str(e.get("DetectorId") or "")
        plain = _DETECTOR_PLAIN.get(det, "A detector matched.")
        masked = str(e.get("MatchSummary") or "")
        if masked:
            plain += f" What the log keeps is masked: {masked}."
        changed: object = d.get("ChangedFields")
        if isinstance(changed, list) and changed:
            plain += f" Changed: {_labels(cast(list[object], changed))}."
        return f"Detector {det} matched on {tool}", plain
    if et == "flow.rule_of_two":
        mode = str(d.get("FlowMode") or "")
        outcome = {
            "approved": "A human approved it.",
            "denied": "A human was asked and declined, so it's blocked.",
            "blocked": "Flow mode is enforce, so it's blocked.",
            "approval_required": "Flow mode is approve, so a human is asked.",
        }.get(action, f"Flow mode is {mode}, so it's only logged.")
        return (
            f"Rule of Two on {server}.{tool}",
            f"The session already holds: {_labels(d.get('SessionLabels'))}. This tool adds: "
            f"{_labels(d.get('ToolLabels'))}. Together that's untrusted input, private data "
            f"and a way out. {outcome} This check never reads the injection itself.",
        )
    if et == "flow.provenance_match":
        return (
            f"Private data copied into {server}.{tool}",
            "Text from a private result this session read is being sent out in the "
            f"arguments ({e.get('MatchSummary') or 'matched by fingerprint'}). The check "
            "also decodes base64, hex and URL encoding.",
        )
    if et == "approval.requested":
        return (
            f"Human asked about {server}.{tool}",
            "Gatehouse asked the person through the client's own prompt. The model "
            "can't see or answer this question.",
        )
    if et == "approval.granted":
        via = " (a scoped grant answered)" if d.get("Channel") == "grant" else ""
        return f"Approved{via}", f"The call to {server}.{tool} was approved{via}."
    if et == "approval.denied":
        return "Approval denied", f"The call to {server}.{tool} was declined or timed out."
    if et == "control.kill_switch":
        state = str(d.get("State") or "")
        return (
            f"Kill switch {state}",
            "The kill switch file was "
            + (
                "created: every call and result on this machine is now refused."
                if state == "engaged"
                else "removed: traffic can flow again."
            ),
        )
    if et == "control.circuit_breaker":
        return (
            "Session locked by the circuit breaker",
            f"{d.get('Strikes') or 'Several'} high-severity findings in one session. Every "
            "further call is refused until a human unlocks it.",
        )
    if et == "control.signal":
        return (
            f"Remote signal: {d.get('SignalAction') or 'control'}",
            "A Sentinel playbook put a signal on the control queue; `gatehouse listen` "
            f"polled it (outbound only) and the outcome was: {d.get('Outcome') or 'unknown'}. "
            "Signals can only tighten controls, never loosen them.",
        )
    if et == "response.quarantined":
        return (
            "Result quarantined for review",
            "The withheld result is kept for a human: `gatehouse review show "
            f"{d.get('QuarantineId') or '<id>'}`. If released, the agent's next identical "
            "call receives it without calling the server again.",
        )
    if et == "response.released":
        return "Quarantined result released", "A human released it and the agent received it."
    if et == "tools.listed":
        filtered: object = d.get("Filtered")
        hidden = len(cast(list[object], filtered)) if isinstance(filtered, list) else 0
        return (
            f"Tool list from {server} inspected",
            f"Tools offered: {d.get('Offered', '?')}. Visible to the agent: "
            f"{d.get('Visible', '?')}. Hidden: {hidden} "
            f"(pinning: {d.get('PinningMode') or 'strict'}).",
        )
    if et == "tools.list_changed":
        return (
            f"{server} says its tools changed",
            "Calls are paused until the client lists tools again and gatehouse re-checks "
            "them against the pins.",
        )
    if et == "pin.created":
        return f"{tool} pinned", "First time this tool was seen, so it was pinned (TOFU)."
    if et == "policy.tampered":
        return (
            "Policy file changed on disk",
            "The running gatehouse keeps the policy it loaded. A change mid-session is "
            "reported, never loaded, so it can't weaken an active session.",
        )
    if et == "policy.load_failed":
        return (
            "Policy failed to load",
            "Gatehouse keeps running but blocks every call (fail closed), and says why.",
        )
    if et == "classifier.verdict":
        return (
            f"Classifier {e.get('DetectorId') or ''} verdict",
            f"A model-based classifier ran in {d.get('Mode') or 'shadow'} mode: "
            f"{e.get('RuleId') or 'no verdict'}.",
        )
    if et == "auth.denied":
        return "Request without a valid token refused", "HTTP mode: no valid bearer token."
    if et == "gatehouse.fail_open":
        return (
            "Telemetry lost (the one fail-open)",
            "An event sink failed. Calls continue so a full disk isn't an outage, and this "
            "event goes to the sinks that still work.",
        )
    if et == "gatehouse.internal_error":
        return (
            "Internal error, failing closed",
            "Gatehouse couldn't read or write its own state, so it assumed the worst.",
        )
    if et.startswith("protocol."):
        return (
            "Message dropped",
            "The message was malformed or ambiguous. Gatehouse and the server must read "
            "every message the same way, so anything that could be read two ways is dropped.",
        )
    return et, str(e.get("Reason") or "")


# --- steps ----------------------------------------------------------------------------

_LIFECYCLE = {
    "session.started",
    "session.ended",
    "protocol.negotiated",
    "policy.loaded",
    "upstream.exited",
}


def is_step(e: Event) -> bool:
    et = str(e.get("EventType") or "")
    if et in _LIFECYCLE:
        return False
    if et == "classifier.verdict" and e.get("RuleId") == "no-hit":
        return False
    return True


@dataclass
class Step:
    event: Event
    layer: str
    vote: str
    headline: str
    plain: str
    rules: list[str] = field(default_factory=lambda: [])


def build_steps(session_events: Sequence[Event], matches: dict[str, list[str]]) -> list[Step]:
    steps: list[Step] = []
    for e in session_events:
        if not is_step(e):
            continue
        headline, plain = explain(e)
        steps.append(
            Step(
                e,
                layer_of(e),
                vote_of(e),
                headline,
                plain,
                matches.get(str(e.get("EventId")), []),
            )
        )
    return steps


# --- HTML -----------------------------------------------------------------------------

_CSS = """
:root{--bg:#fbfbfa;--fg:#1d1d1b;--muted:#6b6b66;--line:#e3e2dd;--card:#fff;--chip:#f0efea;
--blue:#1d2bd8;--ok:#2e7d4f;--ask:#9a5b00;--no:#b3261e}
@media (prefers-color-scheme:dark){:root{--bg:#161615;--fg:#e9e8e3;--muted:#9c9b95;
--line:#2f2e2b;--card:#1e1e1c;--chip:#2a2926;--blue:#8f99ff;--ok:#6fcf97;--ask:#f2b562;
--no:#ff8a80}}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:0}
.muted{color:var(--muted)}.mono{font-family:ui-monospace,Consolas,monospace;font-size:12.5px}
p{max-width:75ch}
.legend{display:flex;flex-wrap:wrap;gap:8px 16px;margin:12px 0 20px;font-size:13px}
section.s{background:var(--card);border:1px solid var(--line);border-radius:10px;
margin:16px 0;padding:14px 16px}
.shead{display:flex;flex-wrap:wrap;gap:6px 14px;align-items:baseline}
.rules{margin:8px 0 0;display:flex;flex-wrap:wrap;gap:6px}
.rule{font-size:12px;font-weight:600;padding:2px 8px;border-radius:10px;background:var(--chip);
color:var(--no)}
.grid{display:grid;grid-template-columns:minmax(0,220px) minmax(0,1fr);gap:16px;margin-top:12px}
@media (max-width:760px){.grid{grid-template-columns:minmax(0,1fr)}.toc{max-height:160px}}
.toc{margin:0;padding:0;list-style:none;max-height:560px;overflow-y:auto;
border-right:1px solid var(--line);font-size:13px}
.toc li{margin:0}
.toc label{display:block;padding:4px 8px;cursor:pointer;border-radius:4px}
.toc label:hover{background:var(--chip)}
.deck{position:relative}
.deck>input{position:absolute;top:0;left:0;opacity:0;width:1px;height:1px;pointer-events:none}
.deck>.panel{display:none}
.deck>input:checked+.panel{display:block}
.deck>input:focus-visible+.panel{outline:2px solid var(--blue);outline-offset:4px;border-radius:6px}
.count{font-size:12.5px;color:var(--muted)}
h3{font-size:17px;margin:2px 0 10px}
.dg{display:flex;flex-wrap:wrap;gap:4px;align-items:stretch;margin:6px 0 4px}
.dg span{padding:6px 8px;border:1px solid var(--line);border-radius:6px;font-size:12.5px;
color:var(--muted);background:var(--bg)}
.dg .end{font-weight:600;color:var(--fg)}
.dg .miss{text-decoration:line-through}
.dg .on{color:var(--fg);font-weight:600;border-width:2px}
.v-allow{border-color:var(--ok)!important}.v-ask{border-color:var(--ask)!important}
.v-block{border-color:var(--no)!important}
.vote{font-weight:600}.vote.v-allow{color:var(--ok)}.vote.v-ask{color:var(--ask)}
.vote.v-block{color:var(--no)}
.dir{font-size:12.5px;color:var(--muted);margin:0 0 10px}
.tri{display:grid;gap:10px;margin:10px 0}
.tri div{border-left:3px solid var(--line);padding-left:10px}
.tri div.first{border-color:var(--blue)}
.tri b{display:block;font-size:12px;color:var(--muted)}
dl{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:2px 12px;margin:6px 0;
font-size:13px}
dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
.nav{display:flex;gap:8px;margin-top:12px}
.nav label{border:1px solid var(--line);border-radius:6px;padding:6px 12px;cursor:pointer;
min-height:36px;display:inline-flex;align-items:center}
.nav label:hover{border-color:var(--blue)}
footer{margin-top:40px;font-size:12px;color:var(--muted)}
"""


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _rule_chip(rule: str) -> str:
    return f"<span class='rule'>{_e(rule)} {_e(RULE_TITLES.get(rule, ''))}</span>"


def _diagram(step: Step) -> str:
    parts = ["<span class='end'>Agent</span>"]
    for layer in LAYERS:
        if layer.key == step.layer:
            parts.append(f"<span class='on v-{step.vote}'>{_e(layer.name)}</span>")
        else:
            parts.append(f"<span>{_e(layer.name)}</span>")
    reached = reached_server(step.event)
    cls = "end"
    if step.layer == SERVER:
        cls += f" on v-{step.vote}"
    elif reached is False:
        cls += " miss"
    parts.append(f"<span class='{cls}'>MCP server</span>")
    return "<div class='dg'>" + "".join(parts) + "</div>"


_FIELDS = (
    "EventType",
    "Action",
    "DecisionBasis",
    "DetectorId",
    "RuleId",
    "Location",
    "MatchSummary",
    "PolicyRule",
    "ToolRisk",
    "ArgKeys",
    "ArgsHmac",
    "Mitre",
    "Owasp",
)
_VOTE_WORD = {"allow": "allowed", "ask": "asked a human", "block": "blocked"}
_DIRECTION = {
    "client_to_server": "agent → server",
    "server_to_client": "server → agent",
    "internal": "inside gatehouse",
}


def _panel(sid: str, i: int, n: int, step: Step) -> str:
    e = step.event
    layer = LAYER_BY_KEY.get(step.layer)
    who = layer.name if layer else ("gatehouse itself" if step.layer == INTERNAL else "MCP server")
    fields = ""
    for k in _FIELDS:
        v = e.get(k)
        if v in (None, "", []):
            continue
        if isinstance(v, list):
            v = ", ".join(str(x) for x in cast(list[object], v))
        fields += f"<dt>{_e(k)}</dt><dd class='mono'>{_e(v)}</dd>"
    details = _details(e)
    if details:
        shown = json.dumps(details, ensure_ascii=False, default=str)[:600]
        fields += f"<dt>Details</dt><dd class='mono'>{_e(shown)}</dd>"
    rules = "".join(_rule_chip(r) for r in step.rules) or "<span class='muted'>none</span>"
    code = ""
    if layer:
        code = (
            "<div><b>Where in the code (under src/gatehouse/)</b>"
            f"<span class='mono'>{_e(layer.code)}</span></div>"
        )
    nav = ""
    if i > 0:
        nav += f"<label for='{sid}-{i - 1}'>← Previous</label>"
    if i < n - 1:
        nav += f"<label for='{sid}-{i + 1}'>Next →</label>"
    t = str(e.get("TimeGenerated") or "")
    return (
        f"<div class='panel'><div class='count'>Step {i + 1} of {n} · "
        f"<span class='mono'>{_e(t[11:23] or t)}</span> · {_e(e.get('ServerName'))}</div>"
        f"<h3>{_e(step.headline)}</h3>{_diagram(step)}"
        f"<p class='dir'>{_e(_DIRECTION.get(str(e.get('Direction')), ''))} · decided by "
        f"<b>{_e(who)}</b>, which <span class='vote v-{step.vote}'>"
        f"{_e(_VOTE_WORD[step.vote])}</span></p>"
        f"<div class='tri'><div class='first'><b>Plain English</b>{_e(step.plain)}</div>"
        f"<div><b>Gatehouse's reason</b>{_e(e.get('Reason') or '(none recorded)')}</div>"
        f"{code}<div><b>Sentinel rules this event feeds</b><span class='rules'>{rules}</span>"
        f"</div></div><details><summary class='muted'>Event fields (redacted)</summary>"
        f"<dl>{fields}</dl></details><div class='nav'>{nav}</div></div>"
    )


def _session_html(k: int, session_id: str, steps: list[Step], servers: list[str]) -> str:
    sid = f"s{k}"  # ids come from counters only, never from event data
    n = len(steps)
    rules = sorted({r for s in steps for r in s.rules})
    rule_chips = "".join(_rule_chip(r) for r in rules) or (
        "<span class='muted'>No analytics rule would fire.</span>"
    )
    blocked = sum(1 for s in steps if s.event.get("EventType") == "tool.call" and s.vote == "block")
    calls = sum(1 for s in steps if s.event.get("EventType") == "tool.call")
    toc = "".join(
        f"<li><label for='{sid}-{i}'>{i + 1}. {_e(s.headline)}</label></li>"
        for i, s in enumerate(steps)
    )
    deck = "".join(
        f"<input type='radio' name='{sid}' id='{sid}-{i}' aria-label='step {i + 1}'"
        f"{' checked' if i == 0 else ''}>{_panel(sid, i, n, s)}"
        for i, s in enumerate(steps)
    )
    return (
        f"<section class='s'><div class='shead'><h2 class='mono'>{_e(session_id)}</h2>"
        f"<span class='muted'>{_e(', '.join(servers))} · {calls} calls, {blocked} blocked, "
        f"{n} steps</span></div><div class='rules'>Sentinel would raise: {rule_chips}</div>"
        f"<div class='grid'><ol class='toc'>{toc}</ol><div class='deck'>{deck}</div></div>"
        "</section>"
    )


def render_replay(
    events: Sequence[Event], *, title: str = "gatehouse replay", note: str = ""
) -> str:
    """The whole page, as a pure function of the events."""
    sessions = summarize(events)
    matches = sentinel_matches(events)
    budget = MAX_STEPS
    body: list[str] = []
    shown = 0
    # Pick sessions as the report does (findings first), then tell them in time order.
    chosen = sorted(sessions[:MAX_SESSIONS], key=lambda s: str(s.events[0].get("TimeGenerated")))
    for k, s in enumerate(chosen):
        steps = build_steps(s.events, matches)[: min(MAX_STEPS_PER_SESSION, budget)]
        if not steps:
            continue
        body.append(_session_html(k, s.session_id, steps, s.servers))
        budget -= len(steps)
        shown += 1
        if budget <= 0:
            break
    left = len(sessions) - shown
    if left > 0:
        body.append(
            f"<p class='muted'>{left} more session(s) not shown: use --session or --since.</p>"
        )
    if not body:
        body.append("<p class='muted'>No decisions to replay.</p>")
    legend = "".join(
        f"<span><b>{_e(layer.name)}</b> <span class='muted'>{_e(layer.plain)}</span></span>"
        for layer in LAYERS
    )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; "
        "style-src 'unsafe-inline'; img-src 'none'; form-action 'none'; base-uri 'none'\">"
        "<meta name='referrer' content='no-referrer'>"
        f"<title>{_e(title)}</title><style>{_CSS}</style></head><body><main>"
        f"<h1>{_e(title)}</h1><div class='muted'>{_e(note)}</div>"
        "<p>Each step is one decision. The row of boxes is the path from the agent to the "
        "server; the highlighted box is the layer that decided, outlined green for allow, "
        "amber for ask a human, red for block. Pick a step on the left, or use Previous "
        "and Next (arrow keys also work once a step is focused).</p>"
        f"<div class='legend'>{legend}</div>" + "".join(body) + "<footer>Generated by gatehouse "
        f"{_e(__version__)}. Arguments and results are never logged: values are masked or "
        "HMAC fingerprints. This file loads nothing and runs no script. Sentinel matches "
        "mirror detections/rules/ for these events only.</footer></main></body></html>\n"
    )


# --- CLI ------------------------------------------------------------------------------


def add_parser(sub: Any) -> None:
    rp = sub.add_parser(
        "replay", help="write an offline, step-by-step HTML replay of agent sessions"
    )
    rp.add_argument("--events-dir", type=Path, default=None, help="default: the state dir's")
    rp.add_argument(
        "--file", type=Path, action="append", default=[], help="JSONL file (repeatable)"
    )
    rp.add_argument("--session", default=None, help="only this AgentSessionId")
    rp.add_argument("--since", default=None, help="only events this recent, e.g. 30m, 24h, 7d")
    rp.add_argument("--out", type=Path, default=Path("gatehouse-replay.html"))
    rp.add_argument("--title", default="gatehouse replay")


def event_files(events_dir: Path | None, files: Iterable[Path]) -> list[Path]:
    chosen = list(files)
    if chosen:
        return chosen
    d = events_dir or paths.default_events_dir()
    return sorted(d.rglob("*.jsonl")) if d.is_dir() else []


def write_replay(
    files: Sequence[Path],
    out: Path,
    *,
    session: str | None = None,
    since: datetime | None = None,
    title: str = "gatehouse replay",
) -> str:
    events, stats = read_events(files)
    events = filter_events(events, session=session, since=since)
    note = f"{stats.files} file(s), {len(events)} event(s)"
    if stats.skipped_lines:
        note += f", {stats.skipped_lines} unreadable line(s) skipped"
    if stats.truncated:
        note += f", stopped at {MAX_EVENTS} events"
    out.write_text(render_replay(events, title=title, note=note), encoding="utf-8")
    return note


def cmd_replay(args: argparse.Namespace) -> int:
    files = event_files(args.events_dir, args.file)
    if not files:
        sys.stderr.write("gatehouse replay: no event files found\n")
        return 1
    try:
        since = datetime.now(UTC) - parse_since(args.since) if args.since else None
    except ValueError as exc:
        sys.stderr.write(f"gatehouse replay: {exc}\n")
        return 2
    note = write_replay(files, args.out, session=args.session, since=since, title=args.title)
    sys.stdout.write(f"wrote {args.out} ({note})\n")
    return 0
