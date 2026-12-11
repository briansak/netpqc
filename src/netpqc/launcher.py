"""``netpqc serve``: start the API and dashboard and open the browser already signed in.

The dashboard page is public by design (it holds no scan data), so the server
cannot hand the API key to whoever loads it. Instead this command generates a
random key when none is configured, starts the server with it, and opens
``http://host:port/#key=<key>``. A URL fragment is never sent to a server (or in a
``Referer`` header); the dashboard script moves the key into the tab's
``sessionStorage`` and removes it from the address bar. The same approach
protects Jupyter servers.

The key is printed once on the operator's own terminal, so scripts can use it
as ``X-API-Key``. It is new for each run unless ``NETPQC_API_KEYS`` is set.

``--no-auth`` skips the key for a purely local session. It is refused unless the
server binds to a loopback address, and it sets ``NETPQC_LOCAL_ONLY`` so the app
rejects non-loopback ``Host`` headers and cross-origin requests (see
``api.local_only``).
"""

from __future__ import annotations

import ipaddress
import os
import secrets
import sys
import threading
import time
import webbrowser
from collections.abc import Callable, MutableMapping
from typing import Protocol
from urllib.parse import quote

import uvicorn

from netpqc.api.auth import API_KEYS_ENV, load_api_keys
from netpqc.api.local_only import LOCAL_ONLY_ENV

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000
APP = "netpqc.api.main:app"
_LOOPBACK_NAMES = {"localhost"}
_WILDCARDS = {"0.0.0.0", "::", ""}
_BROWSER_WAIT_SECONDS = 30.0
_POLL_SECONDS = 0.1


class Server(Protocol):
    """The part of ``uvicorn.Server`` this module uses."""

    started: bool

    def run(self) -> None: ...


ServerFactory = Callable[[str, int], Server]
Opener = Callable[[str], object]


def _uvicorn_server(host: str, port: int) -> Server:
    return uvicorn.Server(uvicorn.Config(APP, host=host, port=port, log_level="info"))


def resolve_key(environ: MutableMapping[str, str]) -> tuple[str, bool]:
    """The key to sign the browser in with, and whether it was just generated.

    A configured ``NETPQC_API_KEYS`` wins (its first key is used); otherwise a new
    random key is generated.

    Raises:
        ValueError: if a configured key is shorter than the minimum length.
    """
    raw = environ.get(API_KEYS_ENV, "")
    configured = [key.strip() for key in raw.split(",") if key.strip()]
    if not configured:
        return secrets.token_urlsafe(32), True
    load_api_keys(environ)  # validates every key's length
    return configured[0], False


def is_loopback(host: str) -> bool:
    if host in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def login_url(host: str, port: int, key: str | None) -> str:
    """The dashboard URL. With a key it signs a browser in; the key is in the fragment."""
    shown = "127.0.0.1" if host in _WILDCARDS else host
    if ":" in shown:  # IPv6 literal
        shown = f"[{shown}]"
    fragment = "" if key is None else f"#key={quote(key, safe='')}"
    return f"http://{shown}:{port}/{fragment}"


def _open_when_started(
    server: Server, url: str, opener: Opener, stop: threading.Event, wait: float
) -> None:
    """Open the browser once the server accepts connections; give up on stop or timeout."""
    deadline = time.monotonic() + wait
    while not stop.wait(_POLL_SECONDS):
        if server.started:
            opener(url)
            return
        if time.monotonic() >= deadline:
            return


def serve(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    *,
    open_browser: bool = True,
    environ: MutableMapping[str, str] | None = None,
    server_factory: ServerFactory | None = None,
    opener: Opener | None = None,
    no_auth: bool = False,
) -> int:
    """Run the API and dashboard in the foreground until interrupted.

    Returns 2 without starting when ``no_auth`` is requested for a non-loopback host.
    """
    env = os.environ if environ is None else environ
    if no_auth and not is_loopback(host):
        print(
            f"error: --no-auth is only allowed on a loopback address (127.0.0.1, ::1, "
            f"localhost), not {host!r}. Drop --no-auth to use an API key.",
            file=sys.stderr,
        )
        return 2
    if no_auth:
        replaced = bool(env.pop(API_KEYS_ENV, "").strip())
        env[LOCAL_ONLY_ENV] = "1"  # read by the app at startup (api.local_only)
        url = login_url(host, port, None)
        print(f"NetPQC dashboard: {url}")
        print("  Running WITHOUT an API key (--no-auth), reachable from this machine only.")
        print("  Other users and programs on this machine can use it; web pages cannot.")
        if replaced:
            print(f"  Ignoring {API_KEYS_ENV} for this run.")
    else:
        key, generated = resolve_key(env)
        if generated:
            env[API_KEYS_ENV] = key  # read by the app at startup (api.auth.load_api_keys)
        url = login_url(host, port, key)
        print(f"NetPQC dashboard: {url}")
        print("  The key after '#key=' signs your browser in; it is never sent to the server.")
        if generated:
            print(f"  Generated API key for this run (X-API-Key header for scripts): {key}")
            print(f"  Set {API_KEYS_ENV} to use your own key and keep it across restarts.")
        else:
            print(f"  Using the first key from {API_KEYS_ENV}.")
    if not is_loopback(host):
        print(
            f"  WARNING: listening on {host}. The key and scan results cross the network in "
            "clear text; put TLS in front of it or bind to 127.0.0.1."
        )
    print("  Stop the server with Ctrl+C.", flush=True)

    server = (server_factory or _uvicorn_server)(host, port)
    stop = threading.Event()
    opener_thread: threading.Thread | None = None
    if open_browser:
        opener_thread = threading.Thread(
            target=_open_when_started,
            args=(server, url, opener or webbrowser.open, stop, _BROWSER_WAIT_SECONDS),
            daemon=True,
        )
        opener_thread.start()
    try:
        server.run()
    except KeyboardInterrupt:  # pragma: no cover - uvicorn handles Ctrl+C itself
        pass
    finally:
        stop.set()
        if opener_thread is not None:
            opener_thread.join(timeout=2)
    return 0
