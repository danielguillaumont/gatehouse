"""``gatehouse init``: wrap every stdio MCP server in the client configs (D-059).

    gatehouse init                     # show the plan, change nothing
    gatehouse init --write             # back up, then rewrite the configs
    gatehouse init --unwrap --write    # put the original commands back
    gatehouse init --restore [ID]      # restore the backup of an earlier --write

Backups go to ``<state dir>/backups/<id>/`` with a manifest, never next to the config
(a project ``.mcp.json`` backup would end up committed). A restore is refused if the
file changed after gatehouse wrote it, unless ``--force``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, cast

from gatehouse import paths
from gatehouse.clientconfig import (
    CLIENTS,
    STARTER_POLICY,
    Client,
    SectionPlan,
    WrapSettings,
    candidate_files,
    get_section,
    replace_section,
    sections,
    unwrap_servers,
    wrap_servers,
)


def _out(text: str) -> None:
    sys.stdout.write(text + "\n")


def _err(text: str) -> None:
    sys.stderr.write(text + "\n")


def add_parser(sub: Any) -> None:
    ip = sub.add_parser(
        "init", help="wrap the MCP servers in Claude Code, Cursor and VS Code configs"
    )
    ip.add_argument("--write", action="store_true", help="apply the plan (default: show it)")
    ip.add_argument("--project", type=Path, default=None, help="project directory (default: cwd)")
    ip.add_argument(
        "--client",
        action="append",
        choices=CLIENTS,
        default=None,
        help="only these clients (repeatable; default all)",
    )
    ip.add_argument("--no-user", action="store_true", help="skip user-level config files")
    ip.add_argument(
        "--policy",
        type=Path,
        default=None,
        help="policy for the wrapped servers (default <state dir>/policy.yaml; "
        "a starter policy is written there if it doesn't exist)",
    )
    ip.add_argument(
        "--gatehouse-command",
        default=None,
        help="how clients should start gatehouse, e.g. 'uvx gatehouse' "
        "(default: the gatehouse on PATH, else this Python with -m gatehouse)",
    )
    ip.add_argument("--unwrap", action="store_true", help="remove the gatehouse wrapper instead")
    ip.add_argument("--restore", nargs="?", const="latest", default=None, metavar="ID")
    ip.add_argument("--force", action="store_true", help="restore even if the file changed")
    ip.add_argument(
        "--bomb-squad",
        action="store_true",
        help="also run `bombsquad scan` on the project (if installed); advisory only",
    )


def _gatehouse_argv(spec: str | None) -> tuple[str, ...]:
    if spec:
        if os.name != "nt":
            return tuple(shlex.split(spec))
        # Windows: posix=False keeps backslashes, but also the quotes around a token
        return tuple(
            t[1:-1] if len(t) > 1 and t[0] == t[-1] == '"' else t
            for t in shlex.split(spec, posix=False)
        )
    found = shutil.which("gatehouse")
    if found:
        return (str(Path(found).resolve()),)
    return (sys.executable, "-m", "gatehouse")


def _load(path: Path) -> tuple[dict[str, Any] | None, str]:
    try:
        # bytes, so CRLF survives for _dump; utf-8-sig, since some editors write a BOM
        text = path.read_bytes().decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        return None, f"unreadable: {exc}"
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return None, "not plain JSON (comments or trailing commas?): wrap its servers by hand"
    if not isinstance(doc, dict):
        return None, "not a JSON object"
    return cast(dict[str, Any], doc), text


def _dump(doc: dict[str, Any], original: str) -> str:
    """Serialize like the original: same indent unit and line endings."""
    indent: int | str = 2
    lines = original.splitlines()
    if len(lines) > 1:
        lead = lines[1][: len(lines[1]) - len(lines[1].lstrip())]
        if lead == "\t":
            indent = "\t"
        elif lead and set(lead) == {" "}:
            indent = len(lead)
    text = json.dumps(doc, indent=indent, ensure_ascii=False) + "\n"
    if "\r\n" in original:
        text = text.replace("\n", "\r\n")
    return text


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write(path: Path, text: str) -> bytes:
    data = text.encode("utf-8")
    tmp = path.with_name(f".{path.name}.gatehouse-tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)
    return data


def _plans(
    args: argparse.Namespace, ws: WrapSettings | None
) -> list[tuple[Path, str, dict[str, Any], list[SectionPlan]]]:
    project = (args.project or Path.cwd()).resolve()
    clients: list[Client] = list(args.client or CLIENTS)
    out: list[tuple[Path, str, dict[str, Any], list[SectionPlan]]] = []
    seen: set[Path] = set()
    for client, path, scope in candidate_files(project, Path.home(), os.environ, clients):
        if args.no_user and scope == "user":
            continue
        if path in seen or not path.is_file():
            continue
        seen.add(path)
        doc, text = _load(path)
        if doc is None:
            _out(f"skip  {client} {path}: {text}")
            continue
        file_plans: list[SectionPlan] = []
        for section in sections(client, path, scope, doc, project):
            servers = get_section(doc, section.key_path)
            plan = (
                unwrap_servers(section, servers)
                if ws is None
                else wrap_servers(section, servers, ws)
            )
            file_plans.append(plan)
        if file_plans:
            out.append((path, text, doc, file_plans))
    return out


def _print_plan(plans: list[tuple[Path, str, dict[str, Any], list[SectionPlan]]]) -> int:
    changes = 0
    if not plans:
        _out("No MCP client config with servers found.")
    for _path, _text, _doc, file_plans in plans:
        for plan in file_plans:
            _out(plan.section.label)
            for o in plan.outcomes:
                _out(f"  {o.status:<11} {o.name}" + (f"  ({o.detail})" if o.detail else ""))
                changes += o.status in ("wrapped", "unwrapped")
    return changes


def cmd_init(args: argparse.Namespace) -> int:
    if args.restore is not None:
        return _restore(str(args.restore), bool(args.force))
    policy = (args.policy or paths.state_dir() / "policy.yaml").expanduser().resolve()
    ws = None if args.unwrap else WrapSettings(_gatehouse_argv(args.gatehouse_command), str(policy))
    plans = _plans(args, ws)
    changes = _print_plan(plans)
    if ws is not None:
        _out(f"gatehouse: {' '.join(ws.gatehouse)}")
        _out(
            f"policy:    {policy}"
            + ("" if policy.exists() else "  (a starter policy will be written)")
        )
    if args.bomb_squad:
        _bomb_squad((args.project or Path.cwd()).resolve())
    if not changes:
        _out("Nothing to change.")
        return 0
    if not args.write:
        _out(f"\n{changes} server(s) would change. Nothing written; pass --write to apply.")
        return 0
    if ws is not None and not policy.exists():
        policy.parent.mkdir(parents=True, exist_ok=True)
        policy.write_text(STARTER_POLICY, encoding="utf-8")
        _out(f"wrote starter policy {policy}")
    backup_id, bdir = _new_backup_dir()
    manifest: list[dict[str, str]] = []
    for i, (path, text, doc, file_plans) in enumerate(plans):
        if not any(p.changed for p in file_plans):
            continue
        new_doc = doc
        for plan in file_plans:
            new_doc = replace_section(new_doc, plan.section.key_path, plan.servers)
        backup = bdir / f"{i:02d}-{path.name}"
        shutil.copy2(path, backup)
        data = _atomic_write(path, _dump(new_doc, text))
        manifest.append(
            {"original": str(path), "backup": backup.name, "written_sha256": _sha(data)}
        )
        _out(f"wrote {path}")
    (bdir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    _out(f"backup {backup_id} in {bdir}  (undo: gatehouse init --restore {backup_id})")
    if any(Path(m["original"]).name == ".claude.json" for m in manifest):
        _out("note: restart Claude Code; a running instance may rewrite ~/.claude.json.")
    if ws is not None:
        _out("Restart your MCP clients. Each wrapped server's tools are pinned on first use.")
    return 0


def _new_backup_dir() -> tuple[str, Path]:
    root = paths.state_dir() / "backups"
    root.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%S")
    for n in range(100):
        backup_id = stamp if n == 0 else f"{stamp}-{n}"
        try:
            (root / backup_id).mkdir()
        except FileExistsError:
            continue
        return backup_id, root / backup_id
    raise RuntimeError("could not create a backup directory")


def _restore(which: str, force: bool) -> int:
    root = paths.state_dir() / "backups"
    ids = (
        sorted(p.name for p in root.iterdir() if (p / "manifest.json").is_file())
        if root.is_dir()
        else []
    )
    if not ids:
        _err("gatehouse init: no backups to restore")
        return 1
    backup_id = ids[-1] if which == "latest" else which
    bdir = root / backup_id
    if backup_id not in ids:
        _err(f"gatehouse init: no backup {backup_id!r} (have: {', '.join(ids)})")
        return 1
    manifest = cast(list[dict[str, str]], json.loads((bdir / "manifest.json").read_text("utf-8")))
    problems: list[str] = []
    for m in manifest:
        target = Path(m["original"])
        if target.is_file() and _sha(target.read_bytes()) != m["written_sha256"] and not force:
            problems.append(f"{target} changed after gatehouse wrote it")
    if problems:
        for p in problems:
            _err(f"gatehouse init: {p}")
        _err(
            "Nothing restored. Use `gatehouse init --unwrap --write` to keep later edits, "
            "or --force."
        )
        return 1
    for m in manifest:
        shutil.copy2(bdir / m["backup"], m["original"])
        _out(f"restored {m['original']}")
    return 0


def _bomb_squad(project: Path) -> None:
    exe = shutil.which("bombsquad")
    if exe is None:
        _out(
            "bomb-squad: not installed (uv tool install git+https://github.com/danielguillaumont/bomb-squad)"
        )
        return
    _out(f"bomb-squad: scanning {project}")
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [exe, "scan", str(project), "--format", "text"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        _out(f"bomb-squad: failed to run: {exc}")
        return
    for line in (proc.stdout or "").splitlines():
        _out(f"  {line}")
    if proc.returncode not in (0, 1):
        _out(f"bomb-squad: exit {proc.returncode}: {(proc.stderr or '').strip()[:300]}")
