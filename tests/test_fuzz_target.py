"""The fuzz oracle (fuzz/fuzz_framing.py) on its seed corpus and some nasty inputs."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

FUZZ = Path(__file__).resolve().parents[1] / "fuzz"
_spec = importlib.util.spec_from_file_location("fuzz_framing", FUZZ / "fuzz_framing.py")
assert _spec and _spec.loader
fuzz_framing: Any = importlib.util.module_from_spec(_spec)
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


def test_rejections_are_not_findings_after_the_instrumented_reload() -> None:
    """The first CI run reported every rejected frame as a crash: the reload made a new
    FrameError class and check() caught the old one."""
    import gatehouse.proxy.framing as original

    # A second copy of the module, like the instrumented reload, under its own name.
    # Reloading gatehouse.proxy.framing itself would break every other importer.
    spec = importlib.util.spec_from_file_location("framing_copy", original.__file__)
    assert spec and spec.loader
    copy = importlib.util.module_from_spec(spec)
    sys.modules["framing_copy"] = copy  # dataclasses look their module up here
    old = fuzz_framing.framing
    try:
        spec.loader.exec_module(copy)
        assert copy.FrameError is not original.FrameError
        fuzz_framing.framing = copy
        for data in NASTY:
            fuzz_framing.check(data)
    finally:
        fuzz_framing.framing = old
        del sys.modules["framing_copy"]
