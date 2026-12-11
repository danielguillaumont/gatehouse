"""Run the three demo scenes, then write one step-by-step replay of everything they logged.

    uv run python demo/replay_all.py [--out gatehouse-replay.html]

Scene 1 is the rug pull (demo/run_demo.py). Scenes 2 and 3 are the Rule of Two and the
SOC auto-response (demo/scenes.py). Each runs as it does on its own, in a temporary
GATEHOUSE_HOME, so nothing in your profile is touched. The replay (``gatehouse replay``)
is one offline HTML file: open it in a browser and step through each decision, layer by
layer, with the Sentinel rules each event would feed. It takes about a minute.
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "src"))

import run_demo  # noqa: E402
import scenes  # noqa: E402

from gatehouse.replay import write_replay  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, default=Path("gatehouse-replay.html"))
    args = p.parse_args(argv)
    work = Path(tempfile.mkdtemp(prefix="gatehouse-replay-"))
    run_demo.main(["--workdir", str(work / "scene1")])
    scenes.main(["--workdir", str(work / "scenes")])
    files = sorted(work.rglob("*.jsonl"))
    files = [f for f in files if not f.name.startswith("received-")]
    note = write_replay(files, args.out, title="gatehouse demo replay")
    sys.stdout.write(f"\nwrote {args.out.resolve()} ({note})\nopen it in a browser\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
