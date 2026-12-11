"""The launcher (``./netpqc`` and ``bootstrap.py``) that sets netpqc up from a checkout."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO = Path(__file__).resolve().parent.parent


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("netpqc_bootstrap", REPO / "bootstrap.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def bootstrap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """The module, pointed at an empty folder so nothing real is touched."""
    module = _load()
    (tmp_path / "pyproject.toml").write_text("[project]\nname = 'x'\n", encoding="utf-8")
    monkeypatch.setattr(module, "ROOT", tmp_path)
    monkeypatch.setattr(module, "VENV", tmp_path / ".venv")
    monkeypatch.setattr(module, "STAMP", tmp_path / ".venv" / "netpqc-install.json")
    monkeypatch.setattr(module, "LOG", tmp_path / ".netpqc-setup.log")
    return module


# -- Python versions -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "expected"),
    [((3, 10), False), ((3, 11), True), ((3, 13), True), ((3, 14), False), (None, False)],
)
def test_supported_python_versions(
    bootstrap: ModuleType, version: tuple[int, int] | None, expected: bool
) -> None:
    assert bootstrap.is_supported(version) is expected


def test_first_supported_interpreter_wins(
    bootstrap: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    versions = {"/a/python3": (3, 15), "/b/python3.9": (3, 9), "/c/python3.12": (3, 12)}
    monkeypatch.setattr(bootstrap, "python_candidates", lambda: [[p] for p in versions])
    monkeypatch.setattr(bootstrap, "python_version", lambda command: versions[command[0]])
    assert bootstrap.find_python() == ["/c/python3.12"]
    monkeypatch.setattr(bootstrap, "python_version", lambda command: None)
    assert bootstrap.find_python() is None


def test_uv_is_asked_for_the_interpreter_we_found(bootstrap: ModuleType) -> None:
    assert bootstrap.uv_request(None) == ">=3.11,<3.14"
    assert bootstrap.uv_request(["/usr/bin/python3.12"]) == "/usr/bin/python3.12"
    assert bootstrap.uv_request(["py", "-3.12"]) == "3.12"


def test_this_python_is_reported_correctly(bootstrap: ModuleType) -> None:
    assert bootstrap.python_version([sys.executable]) == sys.version_info[:2]
    assert bootstrap.python_version(["/nonexistent/python"]) is None


# -- what to do about .venv ------------------------------------------------------------------


def test_plan(bootstrap: ModuleType) -> None:
    current = {"pyproject": bootstrap.project_hash(), "extras": []}
    stale = {"pyproject": "old", "extras": []}
    plan = bootstrap.plan
    assert plan(current, True, True, False) == "run"
    assert plan(stale, True, True, False) == "install"  # git pull changed the dependencies
    assert plan(None, True, True, False) == "run"  # a developer's own venv is left alone
    assert plan(None, False, False, False) == "create"  # first run
    assert plan(current, False, True, False) == "create"  # our venv broke (Python upgraded)
    assert plan(None, False, True, False) == "refuse"  # someone else's broken .venv
    assert plan(current, True, True, True) == "install"  # `setup`
    assert plan(None, False, False, True) == "create"


def test_extras_survive_in_the_stamp(bootstrap: ModuleType) -> None:
    bootstrap.VENV.mkdir()
    bootstrap.write_stamp(["snmp"])
    stamp = bootstrap.read_stamp()
    assert bootstrap.stamped_extras(stamp) == ["snmp"]
    assert stamp is not None and stamp["pyproject"] == bootstrap.project_hash()
    assert bootstrap.stamped_extras(None) == []


def test_unreadable_stamp_means_no_stamp(bootstrap: ModuleType) -> None:
    bootstrap.VENV.mkdir()
    bootstrap.STAMP.write_text("not json", encoding="utf-8")
    assert bootstrap.read_stamp() is None


def test_setup_rejects_unknown_extras(bootstrap: ModuleType) -> None:
    with pytest.raises(SystemExit) as raised:
        bootstrap.setup_command(["--extras", "snmp,bogus"])
    assert raised.value.code == 2


def test_setup_keeps_extras_from_an_earlier_setup(
    bootstrap: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    bootstrap.VENV.mkdir()
    bootstrap.write_stamp(["postgres"])
    seen: list[object] = []
    monkeypatch.setattr(
        bootstrap, "ensure_ready", lambda extras, force: seen.append((extras, force))
    )
    assert bootstrap.setup_command(["--extras", "snmp"]) == 0
    assert seen == [(["postgres", "snmp"], True)]


def test_a_command_defaults_to_serve(
    bootstrap: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(bootstrap, "ensure_ready", lambda *a, **k: None)
    ran: list[list[str]] = []
    monkeypatch.setattr(bootstrap, "run_command", lambda argv: ran.append(argv) or 0)
    assert bootstrap.main([]) == 0
    assert bootstrap.main(["scan", "192.0.2.1"]) == 0
    assert ran == [[], ["scan", "192.0.2.1"]]


# -- settings ----------------------------------------------------------------------------------


def test_dotenv_parsing(bootstrap: ModuleType) -> None:
    text = """
# comment
NETPQC_USE_MOCK=true
export NETPQC_API_KEYS="abcdefghijklmnop"
NETPQC_DEVICE_USERNAME='ro user'
NETPQC_CONNECT_TIMEOUT=7   # seconds
NETPQC_EMPTY=
OTHER_THING=ignored
NETPQC_NO_EQUALS
# NETPQC_COMMENTED=1
"""
    assert bootstrap.parse_dotenv(text) == {
        "NETPQC_USE_MOCK": "true",
        "NETPQC_API_KEYS": "abcdefghijklmnop",
        "NETPQC_DEVICE_USERNAME": "ro user",
        "NETPQC_CONNECT_TIMEOUT": "7",
    }


def test_environment_prefers_the_shell_and_puts_the_database_next_to_the_code(
    bootstrap: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("NETPQC_DATABASE_URL", raising=False)
    monkeypatch.delenv("NETPQC_USE_MOCK", raising=False)
    monkeypatch.setenv("NETPQC_CONNECT_TIMEOUT", "3")
    (bootstrap.ROOT / ".env").write_text(
        "NETPQC_USE_MOCK=true\nNETPQC_CONNECT_TIMEOUT=9\n", encoding="utf-8"
    )
    env = bootstrap.environment()
    assert env["NETPQC_USE_MOCK"] == "true"
    assert env["NETPQC_CONNECT_TIMEOUT"] == "3"  # the shell wins
    assert env["NETPQC_DATABASE_URL"] == "sqlite:///" + (bootstrap.ROOT / "netpqc.db").as_posix()


def test_a_configured_database_is_kept(
    bootstrap: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NETPQC_DATABASE_URL", "postgresql+psycopg://u:p@h/db")
    assert bootstrap.environment()["NETPQC_DATABASE_URL"] == "postgresql+psycopg://u:p@h/db"


def test_messages_go_to_stderr(bootstrap: ModuleType, capsys: pytest.CaptureFixture[str]) -> None:
    bootstrap.say("hello")  # stdout must stay clean for `./netpqc scan --format json`
    captured = capsys.readouterr()
    assert captured.out == "" and "hello" in captured.err


# -- the launchers ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell launcher")
def test_shell_launcher_is_valid_and_executable() -> None:
    launcher = REPO / "netpqc"
    assert os.access(launcher, os.X_OK)
    assert subprocess.run(["sh", "-n", str(launcher)]).returncode == 0
    assert launcher.read_text(encoding="utf-8").startswith("#!/bin/sh\n")


def test_windows_launcher_calls_the_bootstrap() -> None:
    text = (REPO / "netpqc.cmd").read_text(encoding="utf-8")
    assert '"%~dp0bootstrap.py" %*' in text
    assert "py -3" in text


def test_launchers_keep_their_line_endings() -> None:
    attributes = (REPO / ".gitattributes").read_text(encoding="utf-8")
    assert "netpqc text eol=lf" in attributes and "*.cmd text eol=crlf" in attributes


def test_python_dash_m_netpqc_runs_the_cli() -> None:
    done = subprocess.run(
        [sys.executable, "-m", "netpqc", "--help"], capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0 and "usage: netpqc" in done.stdout


def test_dependencies_are_only_what_the_code_imports() -> None:
    pyproject = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    # Never imported anywhere; they made installs slow and fragile.
    assert "napalm" not in pyproject.split("[project.optional-dependencies]")[0]
    assert "asyncssh" not in pyproject.split("[project.optional-dependencies]")[0]
