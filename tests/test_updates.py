"""Release check and git-checkout update (netpqc.updates, /update routes, dashboard dialog)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from netpqc.db.models import Scan, ScanStatus
from netpqc.db.session import new_session
from netpqc.updates import (
    MIN_CHECK_INTERVAL,
    UpdateError,
    UpdateService,
    fetch_tags,
    fetch_tags_git,
    latest_release,
    parse_version,
    update_mode,
    update_repo,
)

ClientFactory = Callable[..., TestClient]
KEY = "update-key-0123456789abcdef"
NEEDS_GIT = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


# -- versions and settings --------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("0.1.3", (0, 1, 3)),
        ("v0.1.3", (0, 1, 3)),
        ("v10.20.30", (10, 20, 30)),
        ("0.2.0rc1", None),
        ("v0.2.0-rc.1", None),
        ("0.1", None),
        ("latest", None),
        ("", None),
    ],
)
def test_parse_version(text: str, expected: tuple[int, int, int] | None) -> None:
    assert parse_version(text) == expected


def test_latest_release_compares_numbers_and_ignores_other_tags() -> None:
    tags = ["v0.1.9", "v0.1.10", "v0.1.2", "nightly", "v0.2.0-rc1", "0.9.9", "v0.1.10-hotfix"]
    assert latest_release(tags) == "0.1.10"
    assert latest_release(["nightly", "v1"]) is None
    assert latest_release([]) is None


def test_update_mode_and_repo_settings() -> None:
    assert update_mode({}) == "manual"
    assert update_mode({"NETPQC_UPDATE_CHECK": " AUTO "}) == "auto"
    assert update_mode({"NETPQC_UPDATE_CHECK": "off"}) == "off"
    with pytest.raises(ValueError, match="NETPQC_UPDATE_CHECK"):
        update_mode({"NETPQC_UPDATE_CHECK": "yes"})
    assert update_repo({}) == "briansak/netpqc"
    assert update_repo({"NETPQC_UPDATE_REPO": "acme/netpqc-fork"}) == "acme/netpqc-fork"
    for bad in ("netpqc", "a/b/c", "../x", "a b/c", "https://github.com/a/b", "-x/y;rm"):
        with pytest.raises(ValueError, match="NETPQC_UPDATE_REPO"):
            update_repo({"NETPQC_UPDATE_REPO": bad})


# -- asking GitHub (a local server stands in for it) -------------------------------------


@pytest.fixture()
def github() -> Iterator[Callable[[str, int, bytes, dict[str, str] | None], str]]:
    """Serve one canned answer on loopback; returns ``serve(path, status, body, headers)``."""
    answers: dict[str, tuple[int, bytes, dict[str, str]]] = {}
    seen: list[dict[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            seen.append({k.lower(): v for k, v in self.headers.items()})
            status, body, headers = answers.get(self.path, (404, b"{}", {}))
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def serve(path: str, status: int, body: bytes, headers: dict[str, str] | None = None) -> str:
        answers[path] = (status, body, headers or {})
        return f"http://127.0.0.1:{server.server_port}"

    serve.seen = seen  # type: ignore[attr-defined]
    yield serve
    server.shutdown()
    server.server_close()


TAGS_PATH = "/repos/acme/netpqc/tags?per_page=100"


def test_fetch_tags_reads_names_and_identifies_itself(github: Any) -> None:
    base = github(TAGS_PATH, 200, json.dumps([{"name": "v0.1.3"}, {"name": "v0.1.2"}, {}]).encode())
    assert fetch_tags("acme/netpqc", api_base=base) == ["v0.1.3", "v0.1.2"]
    sent = github.seen[0]
    assert sent["user-agent"].startswith("netpqc/")
    assert "x-api-key" not in sent and "authorization" not in sent and "cookie" not in sent


def test_fetch_tags_rate_limit_is_explained(github: Any) -> None:
    base = github(TAGS_PATH, 403, b"{}")
    with pytest.raises(UpdateError, match="HTTP 403.*rate limit"):
        fetch_tags("acme/netpqc", api_base=base)


def test_fetch_tags_does_not_follow_redirects(github: Any) -> None:
    base = github(TAGS_PATH, 302, b"", {"Location": "http://127.0.0.1:1/elsewhere"})
    with pytest.raises(UpdateError, match="HTTP 302"):
        fetch_tags("acme/netpqc", api_base=base)


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (b"<html>", "not JSON"),
        (b'{"name": "v1.0.0"}', "not a list"),
        (b"[" + b" " * 1_100_000 + b"]", "larger than expected"),
    ],
)
def test_fetch_tags_rejects_odd_answers(github: Any, body: bytes, message: str) -> None:
    base = github(TAGS_PATH, 200, body)
    with pytest.raises(UpdateError, match=message):
        fetch_tags("acme/netpqc", api_base=base)


def test_fetch_tags_unreachable_server_is_a_failure() -> None:
    with pytest.raises(UpdateError, match="Could not reach GitHub"):
        fetch_tags("acme/netpqc", api_base="http://127.0.0.1:1", timeout=2)


# -- the service: checking ---------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


def _service(tags: list[str] | Exception, **options: Any) -> tuple[UpdateService, list[str]]:
    asked: list[str] = []

    def fetch(repo: str) -> list[str]:
        asked.append(repo)
        if isinstance(tags, Exception):
            raise tags
        return tags

    options.setdefault("clock", Clock())
    options.setdefault("current", "0.1.3")
    return UpdateService(fetch=fetch, **options), asked


def test_status_before_any_check_asks_nobody() -> None:
    service, asked = _service(["v0.2.0"])
    state = service.status()
    assert state["current_version"] == "0.1.3"
    assert state["latest_version"] is None and state["update_available"] is False
    assert state["can_apply"] is False and state["checked_at"] is None
    assert asked == []


def test_check_finds_a_newer_release_and_links_to_github_only() -> None:
    service, asked = _service(["v0.1.3", "v0.2.0", "v0.1.9"], repo="acme/netpqc", root=None)
    state = service.check()
    assert asked == ["acme/netpqc"]
    assert state["latest_version"] == "0.2.0" and state["update_available"] is True
    assert state["release_notes_url"] == "https://github.com/acme/netpqc/blob/v0.2.0/CHANGELOG.md"
    assert state["download_url"] == "https://github.com/acme/netpqc/archive/refs/tags/v0.2.0.zip"
    assert state["checked_at"] == service._clock()
    # Not a git checkout: there is something to download, but nothing to apply.
    assert state["can_apply"] is False and "not a git checkout" in state["apply_blocked_reason"]


@pytest.mark.parametrize("tags", [["v0.1.3"], ["v0.1.2", "v0.1.3"], ["v0.1.0"]])
def test_check_with_nothing_newer(tags: list[str]) -> None:
    service, _ = _service(tags)
    state = service.check()
    assert state["update_available"] is False and state["can_apply"] is False
    assert state["error"] is None and state["apply_blocked_reason"] is None


def test_a_failed_check_is_reported_not_raised() -> None:
    service, _ = _service(UpdateError("Could not reach GitHub: timed out"))
    state = service.check()
    assert state["error"] == "Could not reach GitHub: timed out"
    assert state["update_available"] is False and state["checked_at"] is None


def test_repeated_checks_within_a_minute_reuse_the_answer() -> None:
    service, asked = _service(["v0.2.0"])
    clock: Clock = service._clock  # type: ignore[assignment]
    service.check()
    clock.advance(MIN_CHECK_INTERVAL - 1)
    service.check()
    assert len(asked) == 1
    clock.advance(2)
    service.check()
    assert len(asked) == 2


def test_no_release_tags_and_an_unparsable_running_version_are_errors() -> None:
    service, _ = _service(["nightly"])
    assert "no release tags" in service.check()["error"]
    service, _ = _service(["v0.2.0"], current="0.2.0rc1")
    state = service.check()
    assert "cannot be compared" in state["error"] and state["update_available"] is False


def test_checking_is_refused_when_turned_off() -> None:
    service, asked = _service(["v0.2.0"], mode="off")
    assert service.status()["mode"] == "off"
    with pytest.raises(UpdateError) as caught:
        service.check()
    assert caught.value.code == "disabled" and asked == []
    with pytest.raises(UpdateError) as caught:
        service.apply()
    assert caught.value.code == "disabled"


# -- the service: updating a checkout (real git, local repositories) ---------------------

GIT_ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
}


def git(cwd: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(cwd), *args], capture_output=True, text=True, env=GIT_ENV, check=True
    )
    return done.stdout.strip()


def pyproject(version: str, dependency: str | None = None) -> str:
    deps = f'"{dependency}"' if dependency else ""
    return f'[project]\nname = "demo"\nversion = "{version}"\ndependencies = [{deps}]\n'


class Repos:
    def __init__(self, upstream: Path, checkout: Path) -> None:
        self.upstream, self.checkout = upstream, checkout

    def release(self, version: str, *, pyproject_version: str | None = None, **kw: Any) -> None:
        (self.upstream / "pyproject.toml").write_text(
            pyproject(pyproject_version or version, kw.get("dependency")), encoding="utf-8"
        )
        git(self.upstream, "commit", "-qam", f"release {version}")
        git(self.upstream, "tag", "-a", f"v{version}", "-m", f"netpqc {version}")

    def service(self, **options: Any) -> UpdateService:
        options.setdefault("current", "0.1.0")
        options.setdefault("fetch", lambda repo: ["v0.1.0", "v0.1.1"])
        return UpdateService(
            root=self.checkout,
            remote_url=str(self.upstream),
            git_protocol="file",
            clock=Clock(),
            **options,
        )


@pytest.fixture()
def repos(tmp_path: Path) -> Repos:
    upstream = tmp_path / "upstream"
    upstream.mkdir()
    git(upstream, "init", "-q", "-b", "main")
    (upstream / "pyproject.toml").write_text(pyproject("0.1.0"), encoding="utf-8")
    (upstream / "notes.txt").write_text("one\n", encoding="utf-8")
    git(upstream, "add", ".")
    git(upstream, "commit", "-qm", "release 0.1.0")
    git(upstream, "tag", "-a", "v0.1.0", "-m", "netpqc 0.1.0")
    checkout = tmp_path / "checkout"
    subprocess.run(["git", "clone", "-q", str(upstream), str(checkout)], env=GIT_ENV, check=True)
    return Repos(upstream, checkout)


@NEEDS_GIT
def test_apply_fast_forwards_the_checkout_to_the_release(repos: Repos) -> None:
    repos.release("0.1.1", dependency="rich>=13")
    service = repos.service()
    state = service.check()
    assert state["can_apply"] is True and state["apply_blocked_reason"] is None
    assert "0.1.0" in (repos.checkout / "pyproject.toml").read_text(encoding="utf-8")

    state = service.apply()

    assert git(repos.checkout, "rev-parse", "HEAD") == git(repos.upstream, "rev-parse", "v0.1.1^{}")
    assert "0.1.1" in (repos.checkout / "pyproject.toml").read_text(encoding="utf-8")
    assert state["applied_version"] == "0.1.1" and state["can_apply"] is False
    assert state["dependencies_changed"] is True
    # The release tag lives in a private ref; the checkout gains no local tag.
    assert "v0.1.1" not in git(repos.checkout, "tag").split()


@NEEDS_GIT
def test_apply_reports_whether_the_requirements_changed(repos: Repos) -> None:
    repos.release("0.1.1")  # only the version line differs: the same packages
    service = repos.service()
    service.check()
    assert service.apply()["dependencies_changed"] is False


@NEEDS_GIT
def test_apply_twice_and_without_a_check_are_refused(repos: Repos) -> None:
    repos.release("0.1.1")
    service = repos.service()
    with pytest.raises(UpdateError, match="check for updates first") as caught:
        service.apply()
    assert caught.value.code == "conflict"
    service.check()
    service.apply()
    with pytest.raises(UpdateError, match="Already updated to 0.1.1") as caught:
        service.apply()
    assert caught.value.code == "conflict"
    assert service.status()["can_apply"] is False


@NEEDS_GIT
def test_apply_is_refused_while_a_scan_runs(repos: Repos) -> None:
    repos.release("0.1.1")
    service = repos.service()
    service.check()
    with pytest.raises(UpdateError, match="scan is running") as caught:
        service.apply(busy=True)
    assert caught.value.code == "conflict"
    assert "0.1.0" in (repos.checkout / "pyproject.toml").read_text(encoding="utf-8")
    service.apply()


@NEEDS_GIT
def test_local_edits_to_tracked_files_block_the_update(repos: Repos) -> None:
    repos.release("0.1.1")
    (repos.checkout / "notes.txt").write_text("my change\n", encoding="utf-8")
    service = repos.service()
    state = service.check()
    assert state["can_apply"] is False and "local changes" in state["apply_blocked_reason"]
    with pytest.raises(UpdateError, match="local changes"):
        service.apply()
    assert (repos.checkout / "notes.txt").read_text(encoding="utf-8") == "my change\n"
    # Files git does not track (.env, the database) do not count.
    (repos.checkout / "notes.txt").write_text("one\n", encoding="utf-8")
    (repos.checkout / "netpqc.db").write_text("data", encoding="utf-8")
    assert repos.service().check()["can_apply"] is True


@NEEDS_GIT
def test_local_commits_stop_the_update_instead_of_merging(repos: Repos) -> None:
    repos.release("0.1.1")
    (repos.checkout / "local.txt").write_text("mine\n", encoding="utf-8")
    git(repos.checkout, "add", "local.txt")
    git(repos.checkout, "commit", "-qm", "local work")
    before = git(repos.checkout, "rev-parse", "HEAD")
    service = repos.service()
    service.check()
    with pytest.raises(UpdateError, match="cannot be fast-forwarded") as caught:
        service.apply()
    assert caught.value.code == "conflict"
    assert git(repos.checkout, "rev-parse", "HEAD") == before
    assert service.status()["applied_version"] is None


@NEEDS_GIT
def test_a_tag_whose_pyproject_names_another_version_is_not_applied(repos: Repos) -> None:
    repos.release("0.1.1", pyproject_version="0.1.5")
    before = git(repos.checkout, "rev-parse", "HEAD")
    service = repos.service()
    service.check()
    with pytest.raises(UpdateError, match="names version 0.1.5"):
        service.apply()
    assert git(repos.checkout, "rev-parse", "HEAD") == before


@NEEDS_GIT
def test_a_missing_tag_is_a_failed_update(repos: Repos) -> None:
    service = repos.service()  # GitHub "lists" v0.1.1, the remote does not have it
    service.check()
    with pytest.raises(UpdateError, match="git fetch failed") as caught:
        service.apply()
    assert caught.value.code == "failed"


@NEEDS_GIT
def test_apply_never_takes_a_version_or_remote_from_outside(
    repos: Repos, monkeypatch: pytest.MonkeyPatch
) -> None:
    repos.release("0.1.1")
    monkeypatch.setenv("GIT_DIR", str(repos.upstream / ".git"))  # must not redirect git
    service = repos.service()
    service.check()
    service.apply()
    assert git(repos.checkout, "rev-parse", "HEAD") == git(repos.upstream, "rev-parse", "v0.1.1^{}")


def test_an_open_server_cannot_update_itself(repos: Repos) -> None:
    service = repos.service(secured=False)
    state = service.check()
    assert state["update_available"] is True and state["can_apply"] is False
    assert "API key or local-only" in state["apply_blocked_reason"]
    with pytest.raises(UpdateError, match="API key or local-only"):
        service.apply()


def test_git_is_only_asked_for_https_by_default() -> None:
    service, _ = _service(["v0.2.0"])
    assert service._git_protocol == "https"
    assert service._remote_url == "https://github.com/briansak/netpqc.git"


# -- routes ------------------------------------------------------------------------------


@pytest.fixture()
def secured(make_client: ClientFactory) -> TestClient:
    return make_client(NETPQC_API_KEYS=KEY)


def _use(client: TestClient, service: UpdateService) -> None:
    client.app.state.updates = service  # type: ignore[attr-defined]


AUTH = {"X-API-Key": KEY}


def test_update_routes_need_the_key(secured: TestClient) -> None:
    assert secured.get("/update").status_code == 401
    assert secured.post("/update/check").status_code == 401
    assert secured.post("/update/apply").status_code == 401


def test_the_service_is_built_from_the_environment(make_client: ClientFactory) -> None:
    client = make_client(NETPQC_API_KEYS=KEY, NETPQC_UPDATE_CHECK="auto")
    service: UpdateService = client.app.state.updates  # type: ignore[attr-defined]
    assert service.mode == "auto" and service.secured is True
    body = client.get("/update", headers=AUTH).json()
    assert body["mode"] == "auto" and body["update_available"] is False
    assert body["checked_at"] is None


def test_an_unauthenticated_server_that_is_not_local_only_is_unsecured(
    make_client: ClientFactory,
) -> None:
    client = make_client()
    assert client.app.state.updates.secured is False  # type: ignore[attr-defined]
    local = make_client(NETPQC_LOCAL_ONLY="1")
    assert local.app.state.updates.secured is True  # type: ignore[attr-defined]


def test_a_bad_setting_stops_startup(make_client: ClientFactory) -> None:
    with pytest.raises(ValueError, match="NETPQC_UPDATE_CHECK"):
        make_client(NETPQC_UPDATE_CHECK="sometimes")


def test_check_route_reports_the_newest_release(secured: TestClient) -> None:
    service, asked = _service(["v0.9.0"], repo="acme/netpqc", root=None)
    _use(secured, service)
    assert secured.get("/update", headers=AUTH).json()["latest_version"] is None
    body = secured.post("/update/check", headers=AUTH).json()
    assert asked == ["acme/netpqc"]
    assert body["latest_version"] == "0.9.0" and body["update_available"] is True
    assert body["release_notes_url"].startswith("https://github.com/acme/netpqc/")
    assert body["can_apply"] is False and "not a git checkout" in body["apply_blocked_reason"]
    # GET shows the same answer without asking again.
    assert secured.get("/update", headers=AUTH).json()["latest_version"] == "0.9.0"
    assert len(asked) == 1


def test_check_route_reports_a_github_failure_in_the_body(secured: TestClient) -> None:
    service, _ = _service(UpdateError("Could not reach GitHub: offline"))
    _use(secured, service)
    response = secured.post("/update/check", headers=AUTH)
    assert response.status_code == 200
    assert response.json()["error"] == "Could not reach GitHub: offline"


def test_routes_refuse_when_updates_are_off(secured: TestClient) -> None:
    _use(secured, _service(["v0.9.0"], mode="off")[0])
    assert secured.get("/update", headers=AUTH).json()["mode"] == "off"
    assert secured.post("/update/check", headers=AUTH).status_code == 403
    assert secured.post("/update/apply", headers=AUTH).status_code == 403


def test_apply_route_without_a_check_is_a_conflict(secured: TestClient) -> None:
    _use(secured, _service(["v0.9.0"], root=None)[0])
    response = secured.post("/update/apply", headers=AUTH)
    assert response.status_code == 409 and "check for updates first" in response.json()["detail"]


def test_apply_route_ignores_a_version_in_the_request(secured: TestClient) -> None:
    service, _ = _service(["v0.9.0"], root=None)
    _use(secured, service)
    secured.post("/update/check", headers=AUTH)
    response = secured.post("/update/apply", headers=AUTH, json={"version": "9.9.9", "url": "x"})
    assert response.status_code == 409  # blocked: not a checkout; the body never mattered
    assert "not a git checkout" in response.json()["detail"]


def test_apply_route_passes_whether_a_scan_is_running(secured: TestClient) -> None:
    service, _ = _service(["v0.9.0"], root=None)
    _use(secured, service)
    seen: list[bool] = []

    def fake_apply(*, busy: bool = False) -> dict[str, Any]:
        seen.append(busy)
        return service.status()

    service.apply = fake_apply  # type: ignore[method-assign]
    secured.post("/update/apply", headers=AUTH)
    with new_session() as db:
        db.add(Scan(targets=["192.0.2.10"], status=ScanStatus.RUNNING))
        db.commit()
    secured.post("/update/apply", headers=AUTH)
    assert seen == [False, True]


@NEEDS_GIT
def test_apply_route_updates_a_checkout(secured: TestClient, repos: Repos) -> None:
    repos.release("0.1.1", dependency="rich>=13")
    service = repos.service()
    _use(secured, service)
    assert secured.post("/update/check", headers=AUTH).json()["can_apply"] is True
    body = secured.post("/update/apply", headers=AUTH).json()
    assert body["applied_version"] == "0.1.1" and body["dependencies_changed"] is True
    assert body["can_apply"] is False
    assert secured.post("/update/apply", headers=AUTH).status_code == 409


# -- the dashboard -----------------------------------------------------------------------


def test_dashboard_has_the_updates_button_and_dialog(secured: TestClient) -> None:
    page = secured.get("/").text
    for ident in (
        "update-button",
        "update-dialog",
        "update-current",
        "update-latest",
        "update-message",
        "update-check",
        "update-apply",
    ):
        assert f'id="{ident}"' in page
    assert "one request to GitHub" in page
    script = secured.get("/ui/static/dashboard.js").text
    assert "/update/check" in script and "/update/apply" in script
    assert 'indexOf("https://github.com/")' in script  # links are limited to github.com


@NEEDS_GIT
def test_fetch_tags_git_lists_tags_without_a_repository(repos: Repos) -> None:
    repos.release("0.1.1")
    git(repos.upstream, "tag", "nightly")  # a lightweight, non-release tag
    names = fetch_tags_git(str(repos.upstream), protocol="file")
    assert sorted(names) == ["nightly", "v0.1.0", "v0.1.1"]
    assert latest_release(names) == "0.1.1"


@NEEDS_GIT
def test_fetch_tags_git_failure_is_an_update_error(tmp_path: Path) -> None:
    with pytest.raises(UpdateError, match="git ls-remote failed"):
        fetch_tags_git(str(tmp_path / "nowhere"), protocol="file")


@NEEDS_GIT
def test_git_only_speaks_the_allowed_protocol(repos: Repos) -> None:
    with pytest.raises(UpdateError, match="ls-remote failed"):
        fetch_tags_git(str(repos.upstream), protocol="https")


@NEEDS_GIT
def test_the_default_check_prefers_git_and_falls_back_to_the_api(
    repos: Repos, monkeypatch: pytest.MonkeyPatch
) -> None:
    repos.release("0.1.1")
    calls: list[str] = []
    monkeypatch.setattr("netpqc.updates.fetch_tags", lambda repo: calls.append(repo) or ["v0.1.9"])
    service = UpdateService(
        current="0.1.0", remote_url=str(repos.upstream), git_protocol="file", clock=Clock()
    )
    assert service.check()["latest_version"] == "0.1.1"
    assert calls == []  # git answered; the API was not asked

    broken = UpdateService(
        current="0.1.0",
        remote_url=str(repos.upstream / "missing"),
        git_protocol="file",
        clock=Clock(),
    )
    assert broken.check()["latest_version"] == "0.1.9"
    assert calls == ["briansak/netpqc"]


@NEEDS_GIT
def test_when_git_and_the_api_both_fail_both_reasons_are_reported(
    repos: Repos, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(repo: str) -> list[str]:
        raise UpdateError("GitHub answered HTTP 403 (GitHub's rate limit; try again later)")

    monkeypatch.setattr("netpqc.updates.fetch_tags", refuse)
    service = UpdateService(
        current="0.1.0",
        remote_url=str(repos.upstream / "missing"),
        git_protocol="file",
        clock=Clock(),
    )
    error = service.check()["error"]
    assert "git ls-remote failed" in error and "HTTP 403" in error
