"""gatehouse learn: a least-privilege proposal from observed use (D-060)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from gatehouse.cli import main
from gatehouse.learn import glob_literal, observe, propose, validate_text
from gatehouse.policy.engine import evaluate
from gatehouse.policy.loader import load_policy

NOW = datetime.now(UTC).isoformat()


def call(
    server: str, tool: str, session: str, action: str = "allowed", **kw: Any
) -> dict[str, Any]:
    return {"TimeGenerated": NOW, "EventType": "tool.call", "ServerName": server,
            "ToolName": tool, "AgentSessionId": session, "Action": action, **kw}  # fmt: skip


def pin(server: str, tool: str) -> dict[str, Any]:
    return {"TimeGenerated": NOW, "EventType": "pin.created", "ServerName": server,
            "ToolName": tool, "AgentSessionId": "s0"}  # fmt: skip


EVENTS = [
    pin("gh", "list_issues"), pin("gh", "delete_repo"), pin("gh", "create_issue"),
    call("gh", "list_issues", "s1", ToolRisk="read"),
    call("gh", "list_issues", "s2", ToolRisk="read"),
    call("gh", "create_issue", "s2", ToolRisk="write"),
    call("mail", "send_email", "s3", ToolRisk="egress", ArgKeys=["to", "body"],
         Details={"EgressDomains": ["mycorp.example"]}),
    call("shell", "run*", "s3", ToolRisk="exec"),
    call("web", "fetch", "s4", action="blocked", ToolRisk="egress"),
]  # fmt: skip


def test_proposal_allows_exactly_what_was_used(tmp_path: Path) -> None:
    text = propose({"version": 1, "default_action": "allow", "pinning": "tofu"}, observe(EVENTS))
    assert validate_text(text) == []
    doc = yaml.safe_load(text)
    assert doc["default_action"] == "block" and doc["pinning"] == "tofu"
    assert doc["servers"]["gh"]["tools"] == {"list_issues": "allow", "create_issue": "allow"}
    assert doc["servers"]["mail"]["tools"] == {"send_email": "require_approval"}
    assert doc["servers"]["shell"]["tools"] == {"run[*]": "require_approval"}
    assert "web" not in (doc["servers"] or {})  # only ever blocked
    assert "listed but never called (blocked): delete_repo" in text
    assert "destinations seen: mycorp.example" in text
    assert "not allowed: fetch (blocked 1x, never allowed)" in text

    p = tmp_path / "p.yaml"
    p.write_text(text, encoding="utf-8")
    pol = load_policy(p).policy
    assert pol is not None
    assert evaluate(pol, "gh", "list_issues").action == "allow"
    assert evaluate(pol, "gh", "delete_repo").action == "block"
    assert evaluate(pol, "shell", "run*").action == "require_approval"
    assert evaluate(pol, "shell", "run_anything").action == "block"  # the * was escaped


def test_existing_rules_are_kept_and_never_loosened() -> None:
    current = {
        "version": 1,
        "default_action": "allow",
        "servers": {"gh": {"tools": {"create_issue": "require_approval", "merge_*": "block"}}},
        "findings": {"medium": "block"},
    }
    text = propose(current, observe(EVENTS), allow_risky=True)
    assert validate_text(text) == []
    doc = yaml.safe_load(text)
    tools = doc["servers"]["gh"]["tools"]
    assert tools["create_issue"] == "require_approval" and tools["merge_*"] == "block"
    assert tools["list_issues"] == "allow"
    assert doc["findings"] == {"medium": "block"}
    assert doc["servers"]["mail"]["tools"] == {"send_email": "allow"}  # --allow-risky


def test_glob_literal() -> None:
    assert glob_literal("a*b?[c]") == "a[*]b[?][[]c]"


def test_cli_needs_history_and_never_touches_the_policy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    events = tmp_path / "ev"
    events.mkdir()
    (events / "events-x.jsonl").write_text(
        "".join(json.dumps(e) + "\n" for e in EVENTS), encoding="utf-8"
    )
    policy = tmp_path / "policy.yaml"
    policy.write_text("version: 1\ndefault_action: allow\npinning: tofu\n", encoding="utf-8")
    before = policy.read_bytes()
    base = ["learn", "--policy", str(policy), "--events-dir", str(events)]
    assert main(base) == 1  # 4 sessions < 5
    assert "fewer than --min-sessions" in capsys.readouterr().err
    assert main([*base, "--min-sessions", "2"]) == 0
    out = capsys.readouterr().out
    assert "+default_action: block" in out and "nothing was enabled" in out
    assert (tmp_path / "policy.proposed.yaml").is_file()
    assert policy.read_bytes() == before
    assert main([*base, "--min-sessions", "1", "--out", str(policy)]) == 2
