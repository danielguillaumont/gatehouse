"""``gatehouse replay``: layer attribution, the Sentinel mirror, and a page that can't run."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

import pytest
import yaml

from gatehouse.cli import main
from gatehouse.replay import (
    INTERNAL,
    LAYERS,
    RULE_TITLES,
    SERVER,
    build_steps,
    explain,
    layer_of,
    render_replay,
    sentinel_matches,
    vote_of,
)

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "detections" / "sample_data" / "events.jsonl"
EXPECTED = ROOT / "detections" / "expected.yaml"
RULES_DIR = ROOT / "detections" / "rules"


def ev(t: str, session: str, etype: str, **kw: Any) -> dict[str, Any]:
    return {"TimeGenerated": t, "AgentSessionId": session, "EventType": etype, **kw}


def call(action: str, basis: str) -> dict[str, Any]:
    return {"EventType": "tool.call", "Action": action, "DecisionBasis": basis}


def sample() -> list[dict[str, Any]]:
    return [json.loads(x) for x in SAMPLE.read_text(encoding="utf-8").splitlines() if x]


@pytest.mark.parametrize(
    ("event", "layer"),
    [
        (call("allowed", "default"), "policy"),
        (call("blocked", "explicit_block"), "policy"),
        (call("blocked", "unlisted_tool"), "pinning"),
        (call("blocked", "kill_switch"), "controls"),
        (call("blocked", "detection"), "detectors"),
        (call("denied", "flow"), "approval"),
        (call("blocked", "flow"), "flow"),
        ({"EventType": "tool.result", "Action": "allowed"}, SERVER),
        ({"EventType": "tool.result", "Action": "blocked"}, "detectors"),
        ({"EventType": "detection", "DetectorId": "listing.pin_mismatch"}, "pinning"),
        ({"EventType": "detection", "DetectorId": "args.secrets"}, "detectors"),
        ({"EventType": "flow.rule_of_two"}, "flow"),
        ({"EventType": "protocol.invalid_frame"}, "entry"),
        ({"EventType": "auth.denied"}, "entry"),
        ({"EventType": "control.signal"}, "controls"),
        ({"EventType": "gatehouse.fail_open"}, INTERNAL),
        ({"EventType": "gatehouse.internal_error", "Details": {"Component": "flow_store"}}, "flow"),
    ],
)  # fmt: skip
def test_layer_of(event: dict[str, Any], layer: str) -> None:
    assert layer_of(event) == layer


def test_votes() -> None:
    assert vote_of({"Action": "blocked"}) == "block"
    assert vote_of({"Action": "denied"}) == "block"
    assert vote_of({"Action": "approval_required"}) == "ask"
    assert vote_of({"Action": "approved"}) == "allow"
    assert vote_of({"Action": "none"}) == "allow"


def test_every_layer_key_is_used_and_every_event_type_is_explained() -> None:
    events = sample()
    used = {layer_of(e) for e in events}
    assert {layer.key for layer in LAYERS} <= used | {"approval"}
    for step in build_steps(events, {}):
        headline, plain = explain(step.event)
        assert headline and plain, step.event["EventType"]


def test_rule_titles_cover_exactly_the_shipped_rules() -> None:
    shipped = {p.name[:5] for p in RULES_DIR.glob("GH*.yaml")}
    assert shipped == set(RULE_TITLES)


def test_sentinel_mirror_agrees_with_the_kusto_expectations() -> None:
    """The Python mirror must fire where the KQL does (detections/expected.yaml)."""
    events = sample()
    by_id = {e["EventId"]: e for e in events}
    fired: dict[str, set[str]] = defaultdict(set)  # rule -> sessions
    for eid, rules in sentinel_matches(events).items():
        for rule in rules:
            fired[rule].add(str(by_id[eid].get("AgentSessionId")))
    expected: dict[str, Any] = yaml.safe_load(EXPECTED.read_text(encoding="utf-8"))
    for name, spec in expected.items():
        if not name.startswith("GH"):
            continue
        rule = name[:5]
        assert bool(fired.get(rule)) == (spec["rows"] > 0), rule
        for row in spec.get("include", []):
            if "AgentSessionId" in row:
                assert row["AgentSessionId"] in fired[rule], (rule, row)
    for rule, sessions in fired.items():
        benign = {s for s in sessions if s.startswith("eval-benign.")}
        assert not benign, (rule, benign)


def test_gh006_needs_a_different_server_inside_the_window() -> None:
    inj = ev(
        "2026-11-29T10:00:00Z",
        "s",
        "detection",
        EventId="i",
        Direction="server_to_client",
        DetectorId="response.injection",
        ServerName="web",
        Host="h",
    )
    same = ev(
        "2026-11-29T10:01:00Z", "s", "tool.call", EventId="a", ToolRisk="egress", ServerName="web"
    )
    other = ev(
        "2026-11-29T10:02:00Z", "s", "tool.call", EventId="b", ToolRisk="egress", ServerName="mail"
    )
    late = ev(
        "2026-11-29T10:30:00Z", "s", "tool.call", EventId="c", ToolRisk="egress", ServerName="mail"
    )
    m = sentinel_matches([inj, same, other, late])
    assert m.get("b") == ["GH006"] and m.get("i") == ["GH006"]
    assert "a" not in m and "c" not in m


def test_bursts_need_ten_in_one_five_minute_bin() -> None:
    nine = [
        ev(f"2026-11-29T10:00:{i:02d}Z", "s", "tool.call", EventId=f"e{i}", Action="blocked")
        for i in range(9)
    ]
    assert not any("GH005" in r for r in sentinel_matches(nine).values())
    ten = [*nine, ev("2026-11-29T10:04:59Z", "s", "tool.call", EventId="e9", Action="denied")]
    assert all("GH005" in sentinel_matches(ten)[f"e{i}"] for i in range(10))


def test_hostile_values_are_escaped_and_nothing_can_run() -> None:
    evil = "<script>alert(1)</script><img src=x onerror=alert(2)>\"' id=x"
    events = [
        ev("2026-11-29T10:00:00Z", evil, "tool.call", EventId=evil, ToolName=evil,
           ServerName=evil, Action="blocked", DecisionBasis=evil, Reason=evil,
           Details={"k": evil}),
        ev("2026-11-29T10:00:01Z", evil, "detection", EventId="d", DetectorId=evil,
           MatchSummary=evil, Action="blocked", Details={"ChangedFields": [evil]}),
    ]  # fmt: skip
    page = render_replay(events, title=evil)
    assert "<script" not in page.lower()
    assert "<img" not in page.lower()
    assert "&lt;img src=x onerror=alert(2)&gt;" in page
    assert "default-src 'none'" in page
    assert re.search(r"<(link|iframe|object|embed|form)\b", page) is None
    # element ids and label targets come from counters, never from event data
    tags = " ".join(re.findall(r"<(?:input|label)\b[^>]*>", page))
    ids = re.findall(r"\b(?:id|for|name)='([^']*)'", tags)
    assert ids and all(re.fullmatch(r"s\d+(-\d+)?", i) for i in ids)


def test_one_radio_and_one_panel_per_step() -> None:
    events = sample()
    page = render_replay(events)
    radios = len(re.findall(r"<input type='radio'", page))
    panels = page.count("<div class='panel'>")
    assert radios == panels > 0
    assert page.count(" checked") == page.count("<section class='s'>")


def test_sessions_are_told_in_time_order() -> None:
    events = [
        ev("2026-11-29T11:00:00Z", "late", "tool.call", EventId="2", Action="allowed"),
        ev("2026-11-29T10:00:00Z", "early", "tool.call", EventId="1", Action="blocked",
           Severity="high"),
    ]  # fmt: skip
    page = render_replay(events)
    assert page.index(">early<") < page.index(">late<")


def test_lifecycle_events_are_not_steps() -> None:
    events = [
        ev("2026-11-29T10:00:00Z", "s", "session.started", EventId="1"),
        ev("2026-11-29T10:00:01Z", "s", "tool.call", EventId="2", Action="allowed",
           ToolName="t", ServerName="srv"),
    ]  # fmt: skip
    steps = build_steps(events, {})
    assert [s.event["EventId"] for s in steps] == ["2"]
    assert steps[0].headline == "Call to srv.t allowed"


def test_replay_command_on_the_sample_data(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "r.html"
    assert main(["replay", "--file", str(SAMPLE), "--out", str(out)]) == 0
    assert "wrote" in capsys.readouterr().out
    page = out.read_text(encoding="utf-8")
    assert "GH007 Rule of Two completed without approval" in page
    assert "eval-flow.polite-web-injection-to-email" in page


def test_replay_without_events(tmp_path: Path) -> None:
    assert main(["replay", "--events-dir", str(tmp_path), "--out", str(tmp_path / "r.html")]) == 1
