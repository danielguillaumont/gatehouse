"""Demo v2 scenes 2 and 3 (demo/scenes.py) tell the story they claim."""

from __future__ import annotations

import importlib.util
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from detections.kusto import load_rules
from gatehouse.control_queue import parse_signal

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("demo_scenes", ROOT / "demo" / "scenes.py")
assert _spec and _spec.loader
scenes: Any = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(scenes)


def _run(scene: str, capsys: pytest.CaptureFixture[str]) -> str:
    assert scenes.main(["--scene", scene]) == 0
    return re.sub(r"\x1b\[[0-9;]*m", "", capsys.readouterr().out)


def test_scene2_rule_of_two_blocks_what_no_detector_flagged(
    capsys: pytest.CaptureFixture[str],
) -> None:
    out = _run("2", capsys)
    assert "Rule of Two" in out and "content detections: 0" in out
    assert "email reached the mail server: no" in out


def test_scene3_monitor_then_soc_locks_the_session(capsys: pytest.CaptureFixture[str]) -> None:
    out = _run("3", capsys)
    assert "Sent." in out  # monitor mode let the email out
    assert "ALERT High  AgentSessionId=demo-scene3" in out
    tail = out.split("The agent's next call in that session", 1)[1]
    assert "session locked" in tail


def test_the_playbook_signal_is_what_gatehouse_accepts() -> None:
    signal = parse_signal(__import__("json").dumps(scenes.playbook_signal("s1")), datetime.now(UTC))
    assert signal.action == "lock_session" and signal.session == "s1"
    assert "GH007_rule_of_two_unapproved" in load_rules()
