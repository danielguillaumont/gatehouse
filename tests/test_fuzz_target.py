"""The fuzz oracle (fuzz/fuzz_framing.py) on its seed corpus and some nasty inputs."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

FUZZ = Path(__file__).resolve().parents[1] / "fuzz"
_spec = importlib.util.spec_from_file_location("fuzz_framing", FUZZ / "fuzz_framing.py")
assert _spec and _spec.loader
fuzz_framing = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fuzz_framing)

NASTY = [
    b"",
    b"\n" * 10,
    b"\x00" + b"a" * 200 + b"\n",
    b'{"jsonrpc":"2.0","id":true,"result":{}}',
    b'{"jsonrpc":"2.0","method":"m","params":NaN}',
    b"[" * 5000,
    b'\xff{"jsonrpc":"2.0","id":1,"method":"\xc3\x28"}',
    rb'{"jsonrpc":"2.0","id":1,"method":"m","x":"\ud800"}',  # found by this oracle (D-061)
    rb'{"jsonrpc":"2.0","id":"\udc00","method":"m"}',
]


@pytest.mark.parametrize("path", sorted((FUZZ / "corpus").iterdir()), ids=lambda p: p.name)
def test_seed_corpus(path: Path) -> None:
    fuzz_framing.check(path.read_bytes())


@pytest.mark.parametrize("data", NASTY)
def test_nasty_inputs(data: bytes) -> None:
    fuzz_framing.check(data)
