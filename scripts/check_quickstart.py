"""Run the README quick start, as written, in a fresh clone (the `quickstart` CI job).

    uv run python scripts/check_quickstart.py [--ref SHA] [--workdir DIR]

The commands are read from README.md at run time (the first code block under
"## Quick start", the YAML policy example and the `gatehouse serve` block), so the job
always tests what the README says. Each line runs on its own, in the shell a reader on
that OS would use: bash on Linux, Windows PowerShell 5.1 on Windows (the default
Windows shell, and the strictest one: it has no `&&`).

Where a line can't run unattended, the check says so and does the closest real thing:

- `git clone ...` clones the public repository; with --ref the clone then checks out
  that commit, so CI tests the commit under test, not whatever main is.
- `cd DIR` changes the directory the following lines run in.
- `gatehouse run ...` is a stdio proxy that waits for a client, so the line is started
  as written and driven by a real MCP client: initialize, tools/list, then a call
  that must return the forecast.
- `gatehouse serve ...` is started as written in front of the demo's HTTP server
  (demo/weather_http.py, standing in for "your server") and must answer an MCP
  initialize over HTTP.
- `claude ...` lines are skipped: CI has no Claude Code (D-062 records the live check).

All gatehouse state goes into a temporary GATEHOUSE_HOME.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gatehouse.client import StdioClient  # noqa: E402

WINDOWS = os.name == "nt"
FENCE = "```"


def log(text: str) -> None:
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def shell(line: str) -> list[str]:
    if WINDOWS:
        # -Command reports success/failure, not the native exit code: pass it through.
        return [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f"{line}; exit $LASTEXITCODE",
        ]
    return ["bash", "-c", line]


def section(readme: str, heading: str) -> str:
    start = readme.index(f"\n{heading}\n")
    end = readme.find("\n## ", start + len(heading) + 2)
    return readme[start : end if end != -1 else len(readme)]


def blocks(text: str) -> list[tuple[str, str]]:
    """(info string, body) of each fenced code block."""
    pattern = re.compile(r"^```([^\n]*)\n(.*?)^```", re.MULTILINE | re.DOTALL)
    return [(m.group(1).strip(), m.group(2)) for m in pattern.finditer(text)]


def commands(body: str) -> list[str]:
    out: list[str] = []
    for raw in body.splitlines():
        line = raw.split("  #", 1)[0].strip()  # trailing comments
        if line and not line.startswith("#"):
            out.append(line)
    return out


class Checker:
    def __init__(self, workdir: Path, ref: str | None) -> None:
        self.cwd = workdir
        self.ref = ref
        self.env = {**os.environ, "GATEHOUSE_HOME": str(workdir / "gatehouse-home")}
        self.env.pop("VIRTUAL_ENV", None)  # the clone gets its own environment
        self.failures: list[str] = []

    def fail(self, what: str) -> None:
        log(f"FAIL  {what}")
        self.failures.append(what)

    def run(self, line: str, timeout: float = 900) -> bool:
        if re.fullmatch(r"cd \S+", line):
            self.cwd = self.cwd / line[3:]
            log(f"ok    {line}  (now in {self.cwd})")
            return True
        log(f"$     {line}")
        proc = subprocess.run(
            shell(line),
            cwd=self.cwd,
            env=self.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        for out in (proc.stdout, proc.stderr):
            for text in out.splitlines()[-15:]:
                log(f"      {text}")
        if proc.returncode != 0:
            self.fail(f"{line}  (exit {proc.returncode})")
            return False
        log(f"ok    {line}")
        return True

    def clone(self, line: str) -> bool:
        """Run the clone line as written; then follow any `&& cd DIR` in it."""
        if not self.run(line):
            return False
        url = line.split("&&")[0].split()[2]
        repo = self.cwd / url.rstrip("/").split("/")[-1].removesuffix(".git")
        if self.ref:
            subprocess.run(["git", "-C", str(repo), "fetch", "-q", "origin", self.ref], check=True)
            subprocess.run(["git", "-C", str(repo), "checkout", "-q", self.ref], check=True)
            log(f"      (checked out {self.ref} to test this commit)")
        for part in line.split("&&")[1:]:
            if re.fullmatch(r"cd \S+", part.strip()):
                self.cwd = self.cwd / part.strip()[3:]
        return True

    def stdio_proxy(self, line: str) -> None:
        log(f"$     {line}   (driven by an MCP client)")
        try:
            with StdioClient(shell(line), env=self.env, cwd=str(self.cwd), timeout=120) as client:
                client.initialize(client_name="quickstart-check")
                names = [t["name"] for t in client.list_tools()]
                resp = client.call_tool("get_forecast", {"city": "Paris"})
            text = json.dumps(resp)
            if "get_forecast" not in names or "Sunny in Paris" not in text:
                self.fail(f"{line}  (tools {names}, call answered {text[:200]})")
                return
            log(f"ok    tools {names}; get_forecast(Paris) answered through gatehouse")
        except Exception as exc:  # report and continue with the next step
            self.fail(f"{line}  ({type(exc).__name__}: {exc})")

    def http_proxy(self, line: str) -> None:
        upstream = subprocess.Popen(
            shell("uv run python demo/weather_http.py 8000"),
            cwd=self.cwd,
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=not WINDOWS,
        )
        proxy = subprocess.Popen(
            shell(line),
            cwd=self.cwd,
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            start_new_session=not WINDOWS,
        )
        log(f"$     {line}   (in front of demo/weather_http.py on :8000)")
        try:
            body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "quickstart-check", "version": "1"},
                    },
                }
            ).encode()
            deadline = time.monotonic() + 180
            answer = ""
            while time.monotonic() < deadline and not answer:
                req = urllib.request.Request(
                    "http://127.0.0.1:8848/mcp",
                    data=body,
                    method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                    },
                )
                try:
                    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 (loopback)
                        answer = resp.read().decode("utf-8", "replace")
                except (urllib.error.URLError, OSError):
                    if proxy.poll() is not None:
                        break
                    time.sleep(2)
            if '"protocolVersion"' in answer and '"serverInfo"' in answer:
                log("ok    initialize over HTTP answered through gatehouse serve")
            else:
                err = (
                    proxy.stderr.read().decode("utf-8", "replace")[-800:]
                    if proxy.poll() is not None and proxy.stderr
                    else ""
                )
                self.fail(f"{line}  (no MCP initialize answer on :8848; {answer[:200]!r} {err})")
        finally:
            for p in (proxy, upstream):
                stop(p)

    def policy_example(self, yaml_text: str) -> None:
        path = self.cwd / "readme-policy-example.yaml"
        path.write_text(yaml_text, encoding="utf-8")
        log("$     the README's example policy")
        self.run(f"uv run gatehouse validate-policy {path.name}")
        path.unlink()


def stop(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    # The shell's children (uv, python) must go too.
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True, check=False
        )
    else:
        os.killpg(proc.pid, 15)
    try:
        proc.wait(timeout=20)
    except subprocess.TimeoutExpired:
        proc.kill()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--ref", default=None, help="commit to check out after cloning")
    p.add_argument(
        "--workdir", type=Path, default=None, help="an empty directory (default: a temp dir)"
    )
    args = p.parse_args(argv)
    workdir = args.workdir or Path(tempfile.mkdtemp(prefix="gatehouse-quickstart-"))
    workdir.mkdir(parents=True, exist_ok=True)
    if any(workdir.iterdir()):
        log(f"{workdir} is not empty")
        return 2
    readme = section((ROOT / "README.md").read_text(encoding="utf-8"), "## Quick start")
    found = blocks(readme)
    if not found:
        log("no code blocks under ## Quick start")
        return 2
    c = Checker(workdir, args.ref)
    log(f"shell: {'Windows PowerShell' if WINDOWS else 'bash'}; workdir: {workdir}")

    first = commands(found[0][1])
    for line in first:
        if line.startswith("git clone"):
            if not c.clone(line):
                break  # nothing else can run without the clone
        elif " gatehouse run " in f" {line} ":
            c.stdio_proxy(line)
        else:
            c.run(line)

    if not c.failures or (c.cwd / "README.md").exists():
        for info, body in found[1:]:
            if info == "yaml":
                c.policy_example(body)
                continue
            for line in commands(body):
                if line.startswith("claude "):
                    log(f"skip  {line}  (no Claude Code in CI)")
                elif " gatehouse serve " in f" {line} ":
                    c.run("uv sync --extra http")  # the README's stated prerequisite
                    c.http_proxy(line)
                else:
                    c.run(line)
        c.run("uv run gatehouse init")  # "run `gatehouse init` from your project" (dry run)

    log("")
    if c.failures:
        log(f"{len(c.failures)} step(s) failed:")
        for f in c.failures:
            log(f"  - {f}")
        return 1
    log("quick start OK")
    shutil.rmtree(workdir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
