"""Coverage-guided fuzzing of the stdio framer (atheris, Linux CI: .github/workflows/fuzz.yml).

    uv run --with atheris==3.1.0 python fuzz/fuzz_framing.py -max_total_time=300 fuzz/corpus

``check`` is the oracle and has no atheris dependency, so tests/test_fuzz_target.py runs
the same checks on every platform. A finding is any exception other than the framer's
own errors, a frame that doesn't survive re-encoding, or a reader line that breaks the
size limit or contains a newline.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import anyio

import gatehouse.proxy.framing

# check() goes through this module object. main() replaces it with an instrumented
# reload, whose FrameError is a different class from the one imported first.
framing: Any = gatehouse.proxy.framing

LIMIT = 64


def check(data: bytes) -> None:
    try:
        frame = framing.parse_frame(data)
    except (framing.FrameError, framing.BatchFrame):
        pass
    else:
        again = framing.parse_frame(framing.encode(frame.obj))
        assert again.obj == frame.obj and again.kind == frame.kind and again.id == frame.id

    if not data:
        return
    step = data[0] % 13 + 1
    chunks = [data[i : i + step] for i in range(1, len(data), step)]

    async def drain() -> None:
        it = iter(chunks)

        async def receive() -> bytes:
            return next(it, b"")

        reader = framing.LineReader(receive, max_bytes=LIMIT)
        for _ in range(len(data) + 2):
            item = await reader.next()
            if item is None:
                return
            if isinstance(item, framing.Oversized):
                assert item.size > LIMIT
            else:
                assert len(item) <= LIMIT and b"\n" not in item and item.strip()
        raise AssertionError("reader did not reach EOF")

    anyio.run(drain)


def instrumented(atheris: Any) -> Any:
    with atheris.instrument_imports():
        return importlib.reload(gatehouse.proxy.framing)


def main() -> None:
    global framing
    atheris: Any = importlib.import_module("atheris")
    framing = instrumented(atheris)
    atheris.Setup(sys.argv, check)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
