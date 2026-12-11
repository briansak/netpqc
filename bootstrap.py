#!/usr/bin/env python3
"""Set up netpqc from a git checkout or an unpacked zip, then run it.

Use it through the launcher in this folder, not directly:

    ./netpqc                  # macOS / Linux: first run sets up, then starts the dashboard
    netpqc.cmd                # Windows (cmd or PowerShell: .\\netpqc.cmd)
    ./netpqc scan 192.0.2.1 -m ssh -m tls_probe
    ./netpqc setup --extras snmp,postgres

What it does, in order:

1. Finds Python 3.11 to 3.13 (or uses ``uv``, which can download one).
2. Creates ``.venv`` next to this file and installs netpqc into it. After a ``git pull``
   that changes ``pyproject.toml`` it installs again by itself.
3. Reads ``NETPQC_*`` settings from ``.env`` (see ``.env.example``) when that file exists.
   Variables already set in the shell win.
4. Runs ``netpqc`` with your arguments; with none it runs ``netpqc serve``.

Only the standard library is used, and the syntax stays valid for old Pythons, so any
Python 3.7+ can start it. It never touches anything outside this folder.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV = ROOT / ".venv"
STAMP = VENV / "netpqc-install.json"
LOG = ROOT / ".netpqc-setup.log"
MIN_PYTHON = (3, 11)
MAX_PYTHON = (3, 13)
UV_PYTHON_REQUEST = ">=3.11,<3.14"
EXTRAS = ("snmp", "postgres", "dev")
IS_WINDOWS = os.name == "nt"

NO_PYTHON = """\
netpqc needs Python 3.11, 3.12 or 3.13, and none was found.
Install one, then run this command again:
  macOS:           brew install python@3.12
  Debian, Ubuntu:  sudo apt install python3 python3-venv
  Fedora:          sudo dnf install python3
  Windows:         winget install Python.Python.3.12
Or install uv (https://docs.astral.sh/uv/); it downloads a suitable Python by itself."""


def say(message: str) -> None:
    print("netpqc: " + message, file=sys.stderr, flush=True)


# -- finding Python --------------------------------------------------------------------


def python_version(command: list[str]) -> tuple[int, int] | None:
    """(major, minor) of the interpreter ``command`` runs, or None if it does not run."""
    probe = "import sys; print('%d.%d' % sys.version_info[:2])"
    try:
        done = subprocess.run(command + ["-c", probe], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode != 0:
        return None
    try:
        major, minor = done.stdout.strip().split(".")
        return int(major), int(minor)
    except ValueError:
        return None


def is_supported(version: tuple[int, int] | None) -> bool:
    return version is not None and MIN_PYTHON <= version <= MAX_PYTHON


def python_candidates() -> list[list[str]]:
    found: list[list[str]] = []
    if sys.executable:
        found.append([sys.executable])
    for name in ("python3.13", "python3.12", "python3.11", "python3", "python"):
        path = shutil.which(name)
        if path:
            found.append([path])
    if IS_WINDOWS and shutil.which("py"):
        found += [["py", "-3.13"], ["py", "-3.12"], ["py", "-3.11"]]
    return found


def find_python() -> list[str] | None:
    """The first interpreter on this machine that netpqc supports."""
    for command in python_candidates():
        if is_supported(python_version(command)):
            return command
    return None


# -- the environment --------------------------------------------------------------------


def venv_python() -> Path:
    return VENV / ("Scripts/python.exe" if IS_WINDOWS else "bin/python")


def project_hash() -> str:
    return hashlib.sha256((ROOT / "pyproject.toml").read_bytes()).hexdigest()


def read_stamp() -> dict[str, object] | None:
    try:
        data = json.loads(STAMP.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def write_stamp(extras: list[str]) -> None:
    STAMP.write_text(json.dumps({"pyproject": project_hash(), "extras": extras}), encoding="utf-8")


def venv_works() -> bool:
    python = venv_python()
    if not python.exists():
        return False
    try:
        done = subprocess.run([str(python), "-c", "import netpqc"], capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0


def stamped_extras(stamp: dict[str, object] | None) -> list[str]:
    value = stamp.get("extras") if stamp else None
    return [str(item) for item in value] if isinstance(value, list) else []


def plan(stamp: dict[str, object] | None, works: bool, venv_exists: bool, force: bool) -> str:
    """What to do: "run", "install" (into the current .venv) or "create" (a new .venv).

    A ``.venv`` without our stamp is the developer's own (``pip install -e .``): it is
    used as it is, and never deleted.
    """
    if force:
        return "install" if works or (venv_exists and stamp is None) else "create"
    if works:
        if stamp is not None and stamp.get("pyproject") != project_hash():
            return "install"  # dependencies may have changed since the last install
        return "run"
    if venv_exists and stamp is None:
        return "refuse"
    return "create"


def run_logged(command: list[str], what: str) -> None:
    """Run ``command`` quietly; on failure show the end of its output and exit."""
    with open(LOG, "ab") as log:
        log.write(("$ " + " ".join(command) + "\n").encode())
        log.flush()
        try:
            done = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
        except OSError as exc:
            say(f"could not {what}: {exc}")
            raise SystemExit(1) from exc
    if done.returncode != 0:
        tail = LOG.read_text(encoding="utf-8", errors="replace").splitlines()[-25:]
        print("\n".join(tail), file=sys.stderr)
        say(f"could not {what} (full log: {LOG})")
        if "ensurepip" in "\n".join(tail):
            say("on Debian or Ubuntu try: sudo apt install python3-venv")
        raise SystemExit(1)


def uv_request(python: list[str] | None) -> str:
    """What to ask ``uv venv --python`` for: the interpreter we found, else any supported one."""
    if python is None:
        return UV_PYTHON_REQUEST
    return python[0] if len(python) == 1 else python[-1].lstrip("-")  # ["py", "-3.12"]


def create_venv() -> None:
    if VENV.exists():
        shutil.rmtree(VENV)
    uv = shutil.which("uv")
    python = find_python()
    if uv:
        run_logged(
            [uv, "venv", "--seed", "--python", uv_request(python), str(VENV)], "create .venv"
        )
    elif python:
        run_logged(python + ["-m", "venv", str(VENV)], "create .venv")
    else:
        print(NO_PYTHON, file=sys.stderr)
        raise SystemExit(1)


def install(extras: list[str]) -> None:
    spec = str(ROOT) + ("[" + ",".join(extras) + "]" if extras else "")
    uv = shutil.which("uv")
    python = str(venv_python())
    if uv:
        command = [uv, "pip", "install", "--python", python, "-e", spec]
    else:
        command = [
            python, "-m", "pip", "install", "--disable-pip-version-check", "-q", "-e", spec,
        ]  # fmt: skip
    run_logged(command, "install netpqc")
    write_stamp(extras)


def ensure_ready(extras: list[str] | None = None, force: bool = False) -> None:
    """Make ``.venv`` ready to run netpqc, installing only when something changed."""
    stamp = read_stamp()
    works = venv_works()
    action = plan(stamp, works, VENV.exists(), force)
    if action == "run":
        return
    if action == "refuse":
        say("the .venv folder here is not usable and was not made by this launcher.")
        say("Delete it (rm -rf .venv) and run this command again.")
        raise SystemExit(1)
    chosen = stamped_extras(stamp) if extras is None else extras
    try:
        LOG.unlink()
    except OSError:
        pass
    if action == "create":
        if find_python() is None and not shutil.which("uv"):
            print(NO_PYTHON, file=sys.stderr)
            raise SystemExit(1)
        say("first run: setting up netpqc in .venv (about a minute, needs internet)...")
        create_venv()
    else:
        say("installing netpqc's dependencies into .venv...")
    install(chosen)
    say("ready.")


# -- settings ---------------------------------------------------------------------------


def parse_dotenv(text: str) -> dict[str, str]:
    """``NETPQC_*`` assignments of a ``.env`` file. Empty values are skipped."""
    values: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :]
        key, equals, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if not equals or not key.startswith("NETPQC_"):
            continue
        if value[:1] in ("'", '"') and value.count(value[0]) >= 2:
            value = value[1 : value.index(value[0], 1)]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        if value:
            values[key] = value
    return values


def environment() -> dict[str, str]:
    """The child's environment: the shell's, plus ``.env`` and a database next to the code."""
    env = dict(os.environ)
    dotenv = ROOT / ".env"
    if dotenv.is_file():
        loaded = {
            k: v
            for k, v in parse_dotenv(dotenv.read_text(encoding="utf-8")).items()
            if k not in env
        }
        env.update(loaded)
        if loaded:
            say(f"using {len(loaded)} setting(s) from .env")
    env.setdefault("NETPQC_DATABASE_URL", "sqlite:///" + (ROOT / "netpqc.db").as_posix())
    return env


# -- commands ---------------------------------------------------------------------------


def setup_command(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="netpqc setup",
        description="Create or refresh .venv and install netpqc (it also happens on first run).",
    )
    parser.add_argument(
        "--extras",
        default="",
        help="comma-separated optional parts: snmp (SNMP and LLDP/CDP walks), "
        "postgres (Postgres database), dev (tests and linters)",
    )
    args = parser.parse_args(argv)
    extras = [e for e in (part.strip() for part in args.extras.split(",")) if e]
    unknown = [e for e in extras if e not in EXTRAS]
    if unknown:
        choices = ", ".join(EXTRAS)
        parser.error(f"unknown extra(s): {', '.join(unknown)} (choose from {choices})")
    # Keep what an earlier setup added, so a later one never drops it.
    wanted = sorted(set(stamped_extras(read_stamp())) | set(extras))
    ensure_ready(wanted, force=True)
    say("setup done. Start it with:  " + ("netpqc.cmd" if IS_WINDOWS else "./netpqc"))
    return 0


def run_command(argv: list[str]) -> int:
    command = [str(venv_python()), "-m", "netpqc"] + (argv or ["serve"])
    env = environment()
    if not IS_WINDOWS:
        os.execve(command[0], command, env)  # replaces this process; Ctrl+C reaches netpqc
    try:
        return subprocess.call(command, env=env)
    except KeyboardInterrupt:
        return 130


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["setup"]:
        return setup_command(args[1:])
    ensure_ready()
    return run_command(args)


if __name__ == "__main__":
    raise SystemExit(main())
