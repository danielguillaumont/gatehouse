"""Property tests (Hypothesis) for the parts that face untrusted bytes: framing and
redaction. The policy compiler has its own differential property test
(tests/policy/test_cedar_differential.py)."""

from __future__ import annotations

import json
import unicodedata
from typing import Any

import anyio
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from gatehouse.events.redact import (
    MAX_DETAIL_DEPTH,
    MAX_DETAIL_ITEMS,
    MAX_FIELD_CHARS,
    redact_str,
    redact_value,
)
from gatehouse.proxy.framing import (
    BatchFrame,
    FrameError,
    FrameKind,
    LineReader,
    Oversized,
    encode,
    parse_frame,
)

SETTINGS = settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])

json_scalar = st.none() | st.booleans() | st.integers(-(2**53), 2**53) | st.text(max_size=20)
json_value = st.recursive(
    json_scalar,
    lambda inner: (
        st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=8), inner, max_size=4)
    ),
    max_leaves=20,
)
request_id = st.integers(-(2**31), 2**31) | st.text(min_size=1, max_size=12)


# --- framing --------------------------------------------------------------------------


@SETTINGS
@given(st.binary(max_size=512))
def test_parse_frame_only_raises_frame_errors(data: bytes) -> None:
    try:
        frame = parse_frame(data)
    except (FrameError, BatchFrame):
        return
    assert frame.kind in set(FrameKind)
    assert isinstance(frame.obj, dict)


@SETTINGS
@given(
    request_id,
    st.text(min_size=1, max_size=30),
    st.dictionaries(st.text(max_size=10), json_value, max_size=5),
)
def test_request_round_trips_on_one_line(
    rid: int | str, method: str, params: dict[str, Any]
) -> None:
    obj = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
    line = encode(obj)
    assert line.endswith(b"\n") and line.count(b"\n") == 1  # newlines in values are escaped
    frame = parse_frame(line)
    assert frame.kind is FrameKind.REQUEST
    assert frame.obj == obj and frame.id == rid and frame.method == method


@SETTINGS
@given(st.text(min_size=1, max_size=8), json_scalar, json_scalar)
def test_duplicate_keys_are_always_rejected(key: str, a: Any, b: Any) -> None:
    k = json.dumps(key)
    text = f'{{"jsonrpc":"2.0","method":"m",{k}:{json.dumps(a)},{k}:{json.dumps(b)}}}'
    with pytest.raises(FrameError):
        parse_frame(text.encode())


@SETTINGS
@given(
    st.lists(st.binary(max_size=40).map(lambda b: b.replace(b"\n", b"")), max_size=12),
    st.lists(st.integers(1, 17), min_size=1, max_size=40),
    st.integers(4, 32),
)
def test_line_reader_is_independent_of_chunking(
    lines: list[bytes], cuts: list[int], limit: int
) -> None:
    stream = b"".join(line + b"\n" for line in lines)
    chunks: list[bytes] = []
    pos, i = 0, 0
    while pos < len(stream):
        n = cuts[i % len(cuts)]
        chunks.append(stream[pos : pos + n])
        pos, i = pos + n, i + 1

    async def read_all() -> list[bytes | int]:
        it = iter(chunks)

        async def receive() -> bytes:
            return next(it, b"")

        reader = LineReader(receive, max_bytes=limit)
        out: list[bytes | int] = []
        while (item := await reader.next()) is not None:
            out.append(item.size if isinstance(item, Oversized) else item)
        return out

    got = anyio.run(read_all)
    want: list[bytes | int] = [  # an oversized line is reported even if it's all blanks
        len(line) if len(line) > limit else line
        for line in lines
        if len(line) > limit or line.strip()
    ]
    assert got == want


# --- redaction ------------------------------------------------------------------------

SECRET = "ghp_" + "Z" * 36  # synthetic, built at runtime (see .gitleaksignore policy)


@SETTINGS
@given(st.text(max_size=2000), st.integers(2, 600))
def test_redacted_text_is_bounded_and_shows_invisible_characters(text: str, limit: int) -> None:
    out = redact_str(text, limit)
    assert len(out) <= max(limit, 1)
    assert not any(unicodedata.category(ch) == "Cf" for ch in out)


@SETTINGS
@given(st.text(max_size=200), st.text(max_size=200))
def test_a_secret_never_survives_redaction(before: str, after: str) -> None:
    text = f"{before} {SECRET} {after}"
    if len(text) > MAX_FIELD_CHARS:
        return
    assert SECRET not in redact_str(text)
    assert SECRET not in json.dumps(redact_value({"k": [text, {"n": text}]}))


def _depth(value: Any) -> int:
    if isinstance(value, dict):
        return 1 + max((_depth(v) for v in value.values()), default=0)  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
    if isinstance(value, list):
        return 1 + max((_depth(v) for v in value), default=0)  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
    return 0


def _widest(value: Any) -> int:
    if isinstance(value, dict | list):
        items: list[Any] = list(value.values()) if isinstance(value, dict) else list(value)  # pyright: ignore[reportUnknownArgumentType, reportUnknownMemberType]
        return max([len(items), *(_widest(v) for v in items)])
    return 0


@SETTINGS
@given(
    st.recursive(
        json_scalar | st.floats(allow_nan=False) | st.text(max_size=3000),
        lambda inner: (
            st.lists(inner, max_size=80) | st.dictionaries(st.text(max_size=5), inner, max_size=80)
        ),
        max_leaves=200,
    )
)
def test_redacted_details_are_bounded_and_serializable(value: Any) -> None:
    out = redact_value(value)
    json.dumps(out)
    assert _depth(out) <= MAX_DETAIL_DEPTH + 1
    assert _widest(out) <= MAX_DETAIL_ITEMS + 1
