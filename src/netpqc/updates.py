"""Look for a newer netpqc release and, in a git checkout, update to it.

The dashboard's **Updates** dialog is the only caller (through ``api/update.py``).

**Checking** lists the repository's tags. With git installed it runs
``git ls-remote --tags https://github.com/<repo>.git`` (the same transport, proxy and
certificate settings as an update, and not subject to the GitHub API's 60-requests-an-hour
limit per address, which a shared office address often uses up). Without git, or if that
fails, it asks the API (``GET /repos/<repo>/tags``). Either way it sends no host names, scan
data or settings: the client's address, and for the API a ``netpqc/<version>`` User-Agent.
It runs when someone clicks *Check for updates*, or once a day when
``NETPQC_UPDATE_CHECK=auto``. ``NETPQC_UPDATE_CHECK=off`` turns checking and updating off.

**Applying** is limited on purpose, because it replaces the code the server runs:

* only a git checkout is updated (a copy installed as a package, or an unpacked zip, is not);
* the tag comes from the server's own last check, never from the request, and must be
  ``vMAJOR.MINOR.PATCH`` and newer than the running version;
* the tag is fetched from ``https://github.com/<repo>.git`` only (``GIT_ALLOW_PROTOCOL=https``),
  with no stored credentials, into a private ref;
* the release's ``pyproject.toml`` must name the same version as the tag;
* the update is a fast-forward of the current branch (``git merge --ff-only``), so local
  commits or tracked-file edits stop it instead of being merged or overwritten;
* it needs an API key or local-only mode, and no scan running.

Nothing is installed or restarted here. The next start of ``./netpqc`` refreshes the
dependencies when ``pyproject.toml`` changed, and applies database migrations.

Trust: a tag is not signed, so this trusts the GitHub repository exactly as ``git pull``
does.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import threading
import tomllib
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from netpqc import __version__

logger = logging.getLogger(__name__)

UPDATE_CHECK_ENV = "NETPQC_UPDATE_CHECK"
UPDATE_REPO_ENV = "NETPQC_UPDATE_REPO"
DEFAULT_REPO = "briansak/netpqc"
MODES = ("manual", "auto", "off")
API_BASE = "https://api.github.com"
GIT_PROTOCOL = "https"

# A second click within this many seconds reuses the last answer (GitHub allows 60
# unauthenticated requests an hour per address).
MIN_CHECK_INTERVAL = 60.0
FETCH_TIMEOUT = 10.0
GIT_TIMEOUT = 180.0
MAX_RESPONSE_BYTES = 1_000_000
UPDATE_REF = "refs/netpqc/update"

_VERSION = re.compile(r"v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})")
_TAG = re.compile(r"v\d{1,6}\.\d{1,6}\.\d{1,6}")
# GitHub owners are letters, digits and hyphens; repository names may also hold _ and .
_REPO = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/(?!\.{1,2}$)[A-Za-z0-9_.-]{1,100}")
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")

Version = tuple[int, int, int]
TagFetcher = Callable[[str], list[str]]


class UpdateError(Exception):
    """A check or update that did not happen.

    ``code`` is ``disabled`` (turned off), ``conflict`` (not allowed in the current state) or
    ``failed`` (GitHub or git did not answer as expected).
    """

    def __init__(self, message: str, code: str = "failed") -> None:
        super().__init__(message)
        self.code = code


# -- settings and versions -------------------------------------------------------------


def update_mode(environ: Mapping[str, str] | None = None) -> str:
    """``manual`` (default), ``auto`` or ``off``; anything else is an error."""
    env = os.environ if environ is None else environ
    value = env.get(UPDATE_CHECK_ENV, "").strip().lower() or "manual"
    if value not in MODES:
        raise ValueError(f"{UPDATE_CHECK_ENV} must be one of: {', '.join(MODES)}")
    return value


def update_repo(environ: Mapping[str, str] | None = None) -> str:
    """The GitHub ``owner/name`` to look at."""
    env = os.environ if environ is None else environ
    value = env.get(UPDATE_REPO_ENV, "").strip() or DEFAULT_REPO
    if not _REPO.fullmatch(value):
        raise ValueError(f"{UPDATE_REPO_ENV} must look like owner/name")
    return value


def parse_version(text: str) -> Version | None:
    """``0.1.3`` or ``v0.1.3`` as numbers; ``None`` for anything else (including ``0.2.0rc1``)."""
    match = _VERSION.fullmatch(text.strip())
    if match is None:
        return None
    major, minor, patch = (int(part) for part in match.groups())
    return major, minor, patch


def latest_release(tags: list[str]) -> str | None:
    """The highest ``vMAJOR.MINOR.PATCH`` tag, as ``MAJOR.MINOR.PATCH``. Other tags are ignored."""
    versions = [v for tag in tags if _TAG.fullmatch(tag) and (v := parse_version(tag)) is not None]
    if not versions:
        return None
    return ".".join(str(part) for part in max(versions))


def checkout_root() -> Path | None:
    """The git checkout this code runs from, or ``None`` when it is not one."""
    root = Path(__file__).resolve().parents[2]
    if (
        (root / ".git").exists()
        and (root / "pyproject.toml").is_file()
        and (root / "src" / "netpqc" / "updates.py").is_file()
    ):
        return root
    return None


# -- asking GitHub ----------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: the API answers directly, and a redirect could leave GitHub."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def fetch_tags(repo: str, *, api_base: str = API_BASE, timeout: float = FETCH_TIMEOUT) -> list[str]:
    """Tag names of ``repo`` (the first 100 that GitHub returns). Raises :class:`UpdateError`."""
    request = urllib.request.Request(
        f"{api_base}/repos/{repo}/tags?per_page=100",
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"netpqc/{__version__}",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=timeout) as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        hint = " (GitHub's rate limit; try again later)" if exc.code in (403, 429) else ""
        raise UpdateError(f"GitHub answered HTTP {exc.code}{hint}") from None
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise UpdateError(f"Could not reach GitHub: {reason}") from None
    if len(body) > MAX_RESPONSE_BYTES:
        raise UpdateError("GitHub's answer was larger than expected")
    try:
        data = json.loads(body)
    except ValueError:
        raise UpdateError("GitHub's answer was not JSON") from None
    if not isinstance(data, list):
        raise UpdateError("GitHub's answer was not a list of tags")
    return [
        item["name"]
        for item in data
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    ]


def run_git(
    *args: str,
    cwd: Path | None = None,
    protocol: str = GIT_PROTOCOL,
    check: bool = True,
    timeout: float = GIT_TIMEOUT,
) -> subprocess.CompletedProcess[str]:
    """Run git without a shell, a prompt or stored credentials, allowing only ``protocol``."""
    env = {k: v for k, v in os.environ.items() if k not in _GIT_LOCATION_VARIABLES}
    env.update(GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL=protocol)
    command = ["git", "-c", "credential.helper=", *args]
    try:
        done = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, env=env, cwd=cwd, check=False
        )
    except FileNotFoundError:
        raise UpdateError("git is not installed on this machine") from None
    except subprocess.TimeoutExpired:
        raise UpdateError(f"git {args[0]} timed out") from None
    if check and done.returncode != 0:
        lines = [line for line in done.stderr.strip().splitlines() if line.strip()]
        detail = lines[-1][:200] if lines else f"exit status {done.returncode}"
        raise UpdateError(f"git {args[0]} failed: {detail}")
    return done


def fetch_tags_git(remote_url: str, *, protocol: str = GIT_PROTOCOL) -> list[str]:
    """Tag names of ``remote_url`` through ``git ls-remote`` (needs no repository)."""
    done = run_git(
        "ls-remote", "--tags", "--refs", remote_url, protocol=protocol, timeout=FETCH_TIMEOUT * 3
    )
    names = []
    for line in done.stdout.splitlines()[:5000]:
        _, _, ref = line.partition("\t")
        if ref.startswith("refs/tags/"):
            names.append(ref[len("refs/tags/") :])
    return names


# -- the service ------------------------------------------------------------------------


class UpdateService:
    """The check and update state of one server process."""

    def __init__(
        self,
        *,
        mode: str = "manual",
        repo: str = DEFAULT_REPO,
        secured: bool = True,
        root: Path | None = None,
        current: str = __version__,
        fetch: TagFetcher | None = None,
        remote_url: str | None = None,
        git_protocol: str = GIT_PROTOCOL,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.mode = mode
        self.repo = repo
        self.secured = secured
        self.root = root
        self.current = current
        self._fetch = fetch or self._discover_tags
        self._remote_url = remote_url or f"https://github.com/{repo}.git"
        self._git_protocol = git_protocol
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.Lock()
        self._last_attempt: datetime | None = None
        self.latest: str | None = None
        self.checked_at: datetime | None = None
        self.error: str | None = None
        self.blocker: str | None = None
        self.applied: str | None = None
        self.dependencies_changed = False

    @classmethod
    def from_environment(
        cls, *, secured: bool, environ: Mapping[str, str] | None = None
    ) -> UpdateService:
        """Read the settings; a bad value raises ``ValueError`` (the server then does not start)."""
        return cls(
            mode=update_mode(environ),
            repo=update_repo(environ),
            secured=secured,
            root=checkout_root(),
        )

    # -- state ---------------------------------------------------------------------------

    @property
    def update_available(self) -> bool:
        latest, current = parse_version(self.latest or ""), parse_version(self.current)
        return latest is not None and current is not None and latest > current

    def status(self) -> dict[str, Any]:
        """The state as the API reports it; asks nobody."""
        available = self.update_available
        tag = f"v{self.latest}" if self.latest else None
        return {
            "mode": self.mode,
            "current_version": self.current,
            "latest_version": self.latest,
            "update_available": available,
            "checked_at": self.checked_at,
            "error": self.error,
            "can_apply": available and self.blocker is None and self.applied is None,
            "apply_blocked_reason": self.blocker if available else None,
            "applied_version": self.applied,
            "dependencies_changed": self.dependencies_changed,
            "release_notes_url": (
                f"https://github.com/{self.repo}/blob/{tag}/CHANGELOG.md" if tag else None
            ),
            "download_url": (
                f"https://github.com/{self.repo}/archive/refs/tags/{tag}.zip" if tag else None
            ),
        }

    def _require_enabled(self) -> None:
        if self.mode == "off":
            raise UpdateError(f"Update checks are turned off ({UPDATE_CHECK_ENV}=off)", "disabled")

    # -- checking ------------------------------------------------------------------------

    def check(self) -> dict[str, Any]:
        """Ask GitHub for the newest release. A failure is reported in ``error``, not raised."""
        self._require_enabled()
        with self._lock:
            now = self._clock()
            recent = self._last_attempt is not None and (
                (now - self._last_attempt).total_seconds() < MIN_CHECK_INTERVAL
            )
            if recent:
                return self.status()
            self._last_attempt = now
            try:
                tags = self._fetch(self.repo)
            except UpdateError as exc:
                self.error = str(exc)
                return self.status()
            self.error = None
            self.checked_at = now
            self.latest = latest_release(tags)
            if self.latest is None:
                self.error = "GitHub lists no release tags for this project"
            elif parse_version(self.current) is None:
                self.error = f"This build's version ({self.current}) cannot be compared"
            self.blocker = self._apply_blocker() if self.update_available else None
            return self.status()

    # -- updating ------------------------------------------------------------------------

    def _discover_tags(self, repo: str) -> list[str]:
        """Tags by ``git ls-remote`` when git is there, else (or if it fails) the GitHub API."""
        problems: list[str] = []
        if shutil.which("git") is not None:
            try:
                return fetch_tags_git(self._remote_url, protocol=self._git_protocol)
            except UpdateError as exc:
                problems.append(str(exc))
        try:
            return fetch_tags(repo)
        except UpdateError as exc:
            problems.append(str(exc))
            raise UpdateError("; ".join(problems)) from None

    def _git(
        self, *args: str, check: bool = True, timeout: float = GIT_TIMEOUT
    ) -> subprocess.CompletedProcess[str]:
        assert self.root is not None
        return run_git(
            *args, cwd=self.root, protocol=self._git_protocol, check=check, timeout=timeout
        )

    def _apply_blocker(self) -> str | None:
        """Why this copy cannot be updated from here, or ``None``."""
        if not self.secured:
            return (
                "Updating from the dashboard needs an API key or local-only mode "
                "(set NETPQC_API_KEYS, or start with `netpqc serve --no-auth`)"
            )
        if self.root is None:
            return (
                "This copy is not a git checkout (a package install or an unpacked zip), "
                "so it cannot update itself. Download the new release instead"
            )
        if shutil.which("git") is None:
            return "git is not installed on this machine"
        try:
            changed = self._git("status", "--porcelain", "--untracked-files=no").stdout.strip()
        except UpdateError as exc:
            return str(exc)
        if changed:
            return "This checkout has local changes to tracked files. Commit or discard them first"
        return None

    def apply(self, *, busy: bool = False) -> dict[str, Any]:
        """Fast-forward the checkout to the release found by the last check.

        Args:
            busy: a scan is pending or running; updating is refused then.
        """
        self._require_enabled()
        with self._lock:
            if self.applied is not None:
                raise UpdateError(
                    f"Already updated to {self.applied}; restart netpqc to use it", "conflict"
                )
            if not self.update_available or self.latest is None:
                raise UpdateError("No newer release is known: check for updates first", "conflict")
            if busy:
                raise UpdateError(
                    "A scan is running, and a restart would end it. Update when it is done",
                    "conflict",
                )
            self.blocker = self._apply_blocker()
            if self.blocker is not None:
                raise UpdateError(self.blocker, "conflict")
            tag = f"v{self.latest}"
            if not _TAG.fullmatch(tag):  # cannot happen: latest comes from latest_release
                raise UpdateError("Refusing an unexpected release name", "conflict")
            self.dependencies_changed = self._fast_forward(tag)
            self.applied = self.latest
            logger.info("Updated the checkout to %s; restart netpqc to use it", tag)
            return self.status()

    def _fast_forward(self, tag: str) -> bool:
        """Fetch ``tag`` and move the branch to it. Returns True if the requirements changed."""
        self._git(
            "fetch", "--no-tags", "--quiet", self._remote_url, f"+refs/tags/{tag}:{UPDATE_REF}"
        )
        commit = self._git("rev-parse", "--verify", f"{UPDATE_REF}^{{commit}}").stdout.strip()
        if not _COMMIT.fullmatch(commit):
            raise UpdateError("git returned an unexpected commit name")
        pyproject = self._git("show", f"{commit}:pyproject.toml").stdout
        try:
            version = tomllib.loads(pyproject)["project"]["version"]
        except (tomllib.TOMLDecodeError, KeyError, TypeError):
            raise UpdateError(f"{tag} has no readable pyproject.toml version") from None
        if version != tag[1:]:
            raise UpdateError(f"{tag} names version {version} in pyproject.toml; not applying it")
        ancestor = self._git("merge-base", "--is-ancestor", "HEAD", commit, check=False)
        if ancestor.returncode != 0:
            raise UpdateError(
                "This checkout has commits (or a history) that the release does not contain, "
                "so it cannot be fast-forwarded. Update it with git",
                "conflict",
            )
        before = self._git("show", "HEAD:pyproject.toml", check=False).stdout
        self._git("merge", "--ff-only", "--quiet", commit)
        head = self._git("rev-parse", "HEAD").stdout.strip()
        if head != commit:
            raise UpdateError("The checkout did not move to the release")
        return _requirements(before) != _requirements(pyproject)


def _requirements(pyproject: str) -> object:
    """What pip would install from this ``pyproject.toml``; ``None`` if it cannot be read."""
    try:
        project = tomllib.loads(pyproject)["project"]
    except (tomllib.TOMLDecodeError, KeyError, TypeError):
        return None
    return (
        project.get("requires-python"),
        project.get("dependencies"),
        project.get("optional-dependencies"),
    )


# Variables that would point git at a different repository than the checkout.
_GIT_LOCATION_VARIABLES = frozenset(
    {"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR"}
)
