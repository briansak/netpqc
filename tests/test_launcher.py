"""``netpqc serve``: generated key, sign-in link, browser opening, CLI wiring."""

from __future__ import annotations

import re
import threading
from urllib.parse import parse_qs

import pytest
import uvicorn

from conftest import ClientFactory
from netpqc import cli, launcher
from netpqc.api.auth import API_KEYS_ENV, MIN_API_KEY_LENGTH, load_api_keys
from netpqc.api.local_only import LOCAL_ONLY_ENV
from netpqc.ui.templating import static_asset

CONFIGURED = "configured-key-0123456789"


class FakeServer:
    """Stands in for uvicorn: "serves" until the browser opener has run."""

    def __init__(self, *, starts: bool = True, wait_for_browser: bool = True) -> None:
        self.started = False
        self._starts = starts
        self._wait = wait_for_browser
        self.browser_opened = threading.Event()

    def run(self) -> None:
        if not self._starts:
            return  # e.g. the port is already in use
        self.started = True
        if self._wait:
            assert self.browser_opened.wait(5), "the browser was never opened"


class Recorder:
    def __init__(self, server: FakeServer) -> None:
        self.server = server
        self.urls: list[str] = []
        self.addresses: list[tuple[str, int]] = []

    def opener(self, url: str) -> bool:
        self.urls.append(url)
        self.server.browser_opened.set()
        return True

    def factory(self, host: str, port: int) -> FakeServer:
        self.addresses.append((host, port))
        return self.server


def _printed_url(output: str) -> str:
    match = re.search(r"NetPQC dashboard: (\S+)", output)
    assert match, output
    return match.group(1)


def _fragment_key(url: str) -> str:
    return parse_qs(url.split("#", 1)[1])["key"][0]


# -- key and link ---------------------------------------------------------------------------


@pytest.mark.parametrize("raw", [None, "", "   ", " , ,"])
def test_a_key_is_generated_when_none_is_configured(raw: str | None) -> None:
    env = {} if raw is None else {API_KEYS_ENV: raw}
    key, generated = launcher.resolve_key(env)
    assert generated and len(key) >= MIN_API_KEY_LENGTH
    assert re.fullmatch(r"[A-Za-z0-9_-]+", key)  # safe in a URL fragment as is
    assert launcher.resolve_key(env)[0] != key  # new every time


def test_a_configured_key_is_used_in_order() -> None:
    env = {API_KEYS_ENV: f" {CONFIGURED} , second-key-0123456789"}
    assert launcher.resolve_key(env) == (CONFIGURED, False)


def test_a_short_configured_key_is_rejected() -> None:
    with pytest.raises(ValueError, match="at least"):
        launcher.resolve_key({API_KEYS_ENV: "short"})


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("127.0.0.1", "http://127.0.0.1:8000/#key=abc"),
        ("localhost", "http://localhost:8000/#key=abc"),
        ("0.0.0.0", "http://127.0.0.1:8000/#key=abc"),  # a wildcard is not browsable
        ("::", "http://127.0.0.1:8000/#key=abc"),
        ("::1", "http://[::1]:8000/#key=abc"),
        ("10.1.2.3", "http://10.1.2.3:8000/#key=abc"),
    ],
)
def test_login_url(host: str, expected: str) -> None:
    assert launcher.login_url(host, 8000, "abc") == expected


def test_login_url_quotes_unusual_keys() -> None:
    key = "a+b/c d&e=f#g"
    url = launcher.login_url("127.0.0.1", 8123, key)
    assert url.startswith("http://127.0.0.1:8123/#key=a%2Bb%2Fc%20d%26e%3Df%23g")
    assert _fragment_key(url) == key  # what the dashboard's URLSearchParams recovers


@pytest.mark.parametrize(
    ("host", "loopback"),
    [("127.0.0.1", True), ("::1", True), ("localhost", True), ("127.9.9.9", True),
     ("0.0.0.0", False), ("::", False), ("10.0.0.5", False), ("lab.example.net", False)],
)  # fmt: skip
def test_is_loopback(host: str, loopback: bool) -> None:
    assert launcher.is_loopback(host) is loopback


# -- serve ----------------------------------------------------------------------------------


def test_serve_generates_a_key_for_the_app_and_opens_the_signed_in_page(
    capsys: pytest.CaptureFixture[str],
) -> None:
    env: dict[str, str] = {}
    recorder = Recorder(FakeServer())
    code = launcher.serve(
        "127.0.0.1",
        8765,
        environ=env,
        server_factory=recorder.factory,
        opener=recorder.opener,
    )
    out = capsys.readouterr().out
    assert code == 0 and recorder.addresses == [("127.0.0.1", 8765)]
    url = _printed_url(out)
    key = _fragment_key(url)
    # The app reads this variable at startup, so the printed key is the one it enforces.
    assert load_api_keys(env) == {key}
    assert recorder.urls == [url]
    assert "never sent to the server" in out and "Generated API key" in out
    assert key in out and "WARNING" not in out


def test_serve_signs_in_with_the_configured_key(capsys: pytest.CaptureFixture[str]) -> None:
    env = {API_KEYS_ENV: f"{CONFIGURED},other-key-0123456789"}
    recorder = Recorder(FakeServer())
    launcher.serve(environ=env, server_factory=recorder.factory, opener=recorder.opener)
    out = capsys.readouterr().out
    assert env[API_KEYS_ENV] == f"{CONFIGURED},other-key-0123456789"  # untouched
    assert recorder.urls == [f"http://127.0.0.1:8000/#key={CONFIGURED}"]
    assert "Using the first key" in out and "Generated" not in out


def test_serve_can_skip_the_browser(capsys: pytest.CaptureFixture[str]) -> None:
    recorder = Recorder(FakeServer(wait_for_browser=False))
    launcher.serve(
        open_browser=False, environ={}, server_factory=recorder.factory, opener=recorder.opener
    )
    assert recorder.urls == []
    assert "NetPQC dashboard: http://127.0.0.1:8000/#key=" in capsys.readouterr().out


def test_serve_does_not_open_the_browser_if_the_server_never_starts() -> None:
    recorder = Recorder(FakeServer(starts=False))
    assert launcher.serve(environ={}, server_factory=recorder.factory, opener=recorder.opener) == 0
    assert recorder.urls == []


def test_serve_warns_when_listening_beyond_loopback(capsys: pytest.CaptureFixture[str]) -> None:
    recorder = Recorder(FakeServer())
    launcher.serve(
        "0.0.0.0", 9000, environ={}, server_factory=recorder.factory, opener=recorder.opener
    )
    out = capsys.readouterr().out
    assert "WARNING: listening on 0.0.0.0" in out and "clear text" in out
    assert recorder.addresses == [("0.0.0.0", 9000)]
    assert recorder.urls[0].startswith("http://127.0.0.1:9000/#key=")


def test_default_server_is_uvicorn_serving_the_app() -> None:
    server = launcher._uvicorn_server("127.0.0.1", 8123)
    assert isinstance(server, uvicorn.Server) and server.started is False
    config = server.config
    assert (config.app, config.host, config.port) == ("netpqc.api.main:app", "127.0.0.1", 8123)


def test_cli_serve_arguments(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, int, bool, bool]] = []

    def fake(host: str, port: int, *, open_browser: bool, no_auth: bool) -> int:
        calls.append((host, port, open_browser, no_auth))
        return 0

    monkeypatch.setattr(cli, "serve", fake)
    assert cli.main(["serve"]) == 0
    assert cli.main(["serve", "--host", "10.0.0.9", "--port", "9001", "--no-browser"]) == 0
    assert cli.main(["serve", "--no-auth"]) == 0
    assert calls == [
        ("127.0.0.1", 8000, True, False),
        ("10.0.0.9", 9001, False, False),
        ("127.0.0.1", 8000, True, True),
    ]


# -- the generated key against the real app -----------------------------------------------------


def test_the_generated_key_unlocks_the_api_but_the_page_stays_public(
    make_client: ClientFactory,
) -> None:
    env: dict[str, str] = {}
    key, _ = launcher.resolve_key(env)
    client = make_client(**{API_KEYS_ENV: key})
    assert client.get("/scans").status_code == 401
    assert client.get("/scans", headers={"X-API-Key": key}).status_code == 200
    # The page holds no scan data and never contains the key: only the URL fragment does.
    page = client.get("/")
    assert page.status_code == 200 and key not in page.text


# -- dashboard side -------------------------------------------------------------------------


def test_dashboard_moves_the_key_out_of_the_address_bar() -> None:
    js = static_asset("dashboard.js")
    assert "new URLSearchParams(window.location.hash.slice(1))" in js
    assert 'params.get("key")' in js and 'params.delete("key")' in js
    assert "window.history.replaceState(" in js and "storeKey(key)" in js
    assert js.index("adoptKeyFromFragment();") < js.index("function init()")


def test_key_dialog_explains_where_the_key_comes_from(make_client: ClientFactory) -> None:
    page = make_client().get("/").text
    dialog = page.split('<dialog id="key-dialog"', 1)[1].split("</dialog>", 1)[0]
    assert "<code>netpqc serve</code>" in dialog and "<code>NETPQC_API_KEYS</code>" in dialog
    assert "set by whoever runs the server" in dialog


# -- serve --no-auth ------------------------------------------------------------------------------


def test_no_auth_serves_a_keyless_link_and_turns_on_local_only_mode(
    capsys: pytest.CaptureFixture[str],
) -> None:
    env: dict[str, str] = {}
    recorder = Recorder(FakeServer())
    code = launcher.serve(
        environ=env, no_auth=True, server_factory=recorder.factory, opener=recorder.opener
    )
    out = capsys.readouterr().out
    assert code == 0
    assert recorder.urls == ["http://127.0.0.1:8000/"] == [_printed_url(out)]
    assert API_KEYS_ENV not in env and env[LOCAL_ONLY_ENV] == "1"
    assert "WITHOUT an API key" in out and "Generated" not in out and "#key" not in out


def test_no_auth_ignores_a_configured_key_and_says_so(capsys: pytest.CaptureFixture[str]) -> None:
    env = {API_KEYS_ENV: CONFIGURED}
    recorder = Recorder(FakeServer())
    launcher.serve(
        environ=env, no_auth=True, server_factory=recorder.factory, opener=recorder.opener
    )
    assert API_KEYS_ENV not in env
    assert f"Ignoring {API_KEYS_ENV}" in capsys.readouterr().out


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.0.2.5", "lab.example.net", ""])
def test_no_auth_is_refused_beyond_loopback(host: str, capsys: pytest.CaptureFixture[str]) -> None:
    env: dict[str, str] = {}
    recorder = Recorder(FakeServer(wait_for_browser=False))
    code = launcher.serve(
        host, environ=env, no_auth=True, server_factory=recorder.factory, opener=recorder.opener
    )
    captured = capsys.readouterr()
    assert code == 2 and recorder.addresses == [] and recorder.urls == []
    assert env == {}  # nothing was changed
    assert "--no-auth is only allowed on a loopback address" in captured.err


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1"])
def test_no_auth_is_allowed_on_loopback(host: str) -> None:
    recorder = Recorder(FakeServer())
    code = launcher.serve(
        host, environ={}, no_auth=True, server_factory=recorder.factory, opener=recorder.opener
    )
    assert code == 0 and recorder.addresses == [(host, 8000)]


def test_cli_no_auth_on_a_public_host_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["serve", "--no-auth", "--host", "0.0.0.0"]) == 2
    assert "loopback" in capsys.readouterr().err


def test_version_flag_prints_the_package_version(capsys: pytest.CaptureFixture[str]) -> None:
    from netpqc import __version__

    with pytest.raises(SystemExit) as caught:
        cli.main(["--version"])
    assert caught.value.code == 0
    assert capsys.readouterr().out.strip() == f"netpqc {__version__}"
