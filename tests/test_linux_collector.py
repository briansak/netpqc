"""Linux login collector: parsers on recorded output, read-only refusals, and the ssh path.

No host is contacted: a fake runner (or a fake SSH channel) answers the allowlisted commands.
"""

from __future__ import annotations

from collections.abc import Mapping

import pytest

from netpqc.collectors import DeviceCredentials, LinuxCollector, get_collector_class
from netpqc.collectors.base import CollectorConnectionError
from netpqc.collectors.linux import (
    MAX_OUTPUT_CHARS,
    CommandRunner,
    distribution_name,
    parse_dpkg,
    parse_openssl_version,
    parse_os_release,
    parse_rpm,
    parse_secure_boot,
    parse_ss_listening,
    upstream_version,
)
from netpqc.core.allowlist import READ_ONLY_LINUX_COMMANDS, CommandNotAllowedError
from netpqc.core.vault import EnvCredentialProvider
from netpqc.discovery import DiscoveryOrchestrator, DiscoverySettings
from netpqc.discovery.methods import HostTarget, normalize_methods

UBUNTU_OS_RELEASE = """\
NAME="Ubuntu"
VERSION="22.04.5 LTS (Jammy Jellyfish)"
ID=ubuntu
ID_LIKE=debian
PRETTY_NAME="Ubuntu 22.04.5 LTS"
VERSION_ID="22.04"
"""
UBUNTU_DPKG = "openssh-server\t1:8.9p1-3ubuntu0.11\nopenssl\t3.0.2-0ubuntu1.18\n"
UBUNTU_OPENSSL = "OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)\n"
UBUNTU_SS = """\
State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
LISTEN 0      128          0.0.0.0:22        0.0.0.0:*
LISTEN 0      4096       127.0.0.53%lo:53    0.0.0.0:*
LISTEN 0      128             [::]:22           [::]:*
ESTAB  0      0           192.0.2.10:22   192.0.2.99:51514
"""
RHEL_RPM = "openssh-server-8.7p1-34.el9.x86_64\nopenssl-3.0.7-27.el9.x86_64\n"
UBUNTU_RUNNER: dict[str, tuple[int, str]] = {
    "cat /etc/os-release": (0, UBUNTU_OS_RELEASE),
    "dpkg-query -W openssh-server openssl": (0, UBUNTU_DPKG),
    "openssl version": (0, UBUNTU_OPENSSL),
    "hostname": (0, "web01\n"),
    "ss -tln": (0, UBUNTU_SS),
    "mokutil --sb-state": (0, "SecureBoot enabled\n"),
}
PASSWORD = "not-a-real-password-123"
CREDS = DeviceCredentials(username="audit", password=PASSWORD)


def _runner(answers: Mapping[str, tuple[int, str]]) -> tuple[list[str], CommandRunner]:
    """A runner that answers from ``answers`` (exit 127 for anything else) and records calls."""
    calls: list[str] = []

    def run(command: str) -> tuple[int, str]:
        calls.append(command)
        return answers.get(command, (127, ""))

    return calls, run


# -- parsers ----------------------------------------------------------------------------------


def test_os_release_fields_and_the_pretty_name() -> None:
    fields = parse_os_release(UBUNTU_OS_RELEASE)
    assert fields["ID"] == "ubuntu"
    assert distribution_name(fields) == "Ubuntu 22.04.5 LTS"
    assert distribution_name(parse_os_release("NAME=Alpine\n")) == "Alpine"
    assert distribution_name({}) is None


def test_os_release_ignores_lines_that_are_not_assignments() -> None:
    fields = parse_os_release("# comment\nnot an assignment\nID=debian\n")
    assert fields == {"ID": "debian"}


def test_dpkg_and_rpm_package_versions() -> None:
    assert parse_dpkg(UBUNTU_DPKG) == {
        "openssh-server": "1:8.9p1-3ubuntu0.11",
        "openssl": "3.0.2-0ubuntu1.18",
    }
    assert parse_rpm(RHEL_RPM) == {
        "openssh-server": "8.7p1-34.el9.x86_64",
        "openssl": "3.0.7-27.el9.x86_64",
    }
    # "openssl-libs" is a different package and must not be read as openssl.
    assert parse_rpm("openssl-libs-3.0.7-27.el9.x86_64\n") == {}
    assert parse_dpkg("dpkg-query: no packages found matching nothing\n") == {}


def test_upstream_version_drops_the_epoch_and_the_distribution_revision() -> None:
    assert upstream_version("1:8.9p1-3ubuntu0.11") == "8.9p1"
    assert upstream_version("8.7p1-34.el9.x86_64") == "8.7p1"
    assert upstream_version("9.2p1") == "9.2p1"


def test_openssl_runtime_version() -> None:
    assert parse_openssl_version(UBUNTU_OPENSSL) == "3.0.2"
    assert parse_openssl_version("OpenSSL 1.1.1w  11 Sep 2023\n") == "1.1.1w"
    assert parse_openssl_version("LibreSSL 3.3.6\n") is None


def test_listening_tcp_ports_come_from_the_local_address_column() -> None:
    # Only LISTEN lines count; the established session on port 22 is ignored.
    assert parse_ss_listening(UBUNTU_SS) == [22, 53]
    assert parse_ss_listening("") == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("SecureBoot enabled\n", True),
        ("SecureBoot disabled\n", False),
        ("This system doesn't support Secure Boot\n", None),
        ("", None),
    ],
)
def test_secure_boot_state(text: str, expected: bool | None) -> None:
    assert parse_secure_boot(text) is expected


# -- read-only allowlist ----------------------------------------------------------------------


@pytest.mark.parametrize("command", ["sshd -T", "cat /etc/shadow", "cat /etc/ssh/sshd_config"])
def test_commands_outside_the_allowlist_are_refused_before_they_run(command: str) -> None:
    calls, run = _runner({})
    collector = LinuxCollector("192.0.2.10", CREDS, runner=run)
    with pytest.raises(CommandNotAllowedError):
        collector._run(command)
    assert calls == []  # never handed to the runner, so never sent to the host


def test_a_newline_cannot_smuggle_a_second_command() -> None:
    _, run = _runner({})
    collector = LinuxCollector("192.0.2.10", CREDS, runner=run)
    with pytest.raises(CommandNotAllowedError):
        collector._run("hostname\nsshd -T")


def test_linux_matching_is_exact_so_the_checked_text_is_the_sent_text() -> None:
    _, run = _runner({})
    collector = LinuxCollector("192.0.2.10", CREDS, runner=run)
    for variant in ("HOSTNAME", "Hostname", "hostname ", "hostname --fqdn"):
        with pytest.raises(CommandNotAllowedError):
            collector._run(variant)


def test_every_collector_command_is_on_the_allowlist() -> None:
    """The commands the collector issues must all be in the allowlist, or it refuses itself."""
    issued = set(UBUNTU_RUNNER) | {"rpm -q openssh-server openssl"}
    assert issued <= READ_ONLY_LINUX_COMMANDS


# -- collector --------------------------------------------------------------------------------


def test_registered_under_the_linux_vendor_key() -> None:
    assert get_collector_class("linux") is LinuxCollector


def test_platform_from_an_ubuntu_host() -> None:
    _, run = _runner(UBUNTU_RUNNER)
    platform = LinuxCollector("192.0.2.10", CREDS, runner=run).get_platform_info()
    assert platform.vendor == "linux"
    assert platform.hostname == "web01"
    assert platform.distribution == "Ubuntu 22.04.5 LTS"
    # os_name stays "OpenSSH" so the Linux rules select on it (see rules/linux.yaml).
    assert platform.os_name == "OpenSSH"
    assert platform.os_version == "8.9p1"
    assert platform.packages == {
        "openssh-server": "1:8.9p1-3ubuntu0.11",
        "openssl": "3.0.2-0ubuntu1.18",
        "openssl (runtime)": "3.0.2",
    }


def test_rpm_hosts_are_read_when_dpkg_is_missing() -> None:
    answers = {
        "cat /etc/os-release": (0, 'PRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"\n'),
        "rpm -q openssh-server openssl": (0, RHEL_RPM),
        "openssl version": (0, "OpenSSL 3.0.7 1 Nov 2022\n"),
    }
    _, run = _runner(answers)
    platform = LinuxCollector("192.0.2.11", CREDS, runner=run).get_platform_info()
    assert platform.distribution == "Rocky Linux 9.4 (Blue Onyx)"
    assert platform.os_version == "8.7p1"
    assert platform.packages["openssl (runtime)"] == "3.0.7"


def test_a_failed_command_leaves_the_field_empty_rather_than_guessing() -> None:
    answers = {k: v for k, v in UBUNTU_RUNNER.items() if k != "cat /etc/os-release"}
    _, run = _runner(answers)
    platform = LinuxCollector("192.0.2.10", CREDS, runner=run).get_platform_info()
    assert platform.distribution is None
    assert platform.os_version == "8.9p1"  # the package query still answered


def test_listening_ports_are_collected_without_sshd_config() -> None:
    calls, run = _runner(UBUNTU_RUNNER)
    crypto = LinuxCollector("192.0.2.10", CREDS, runner=run).get_crypto_config()
    assert crypto.listening_tcp_ports == [22, 53]
    assert crypto.listening_tcp_collected is True
    assert crypto.ssh is None  # sshd -T needs root; the SSH probe covers the wire view
    assert crypto.tls_collected is False
    assert not any(c.startswith("sshd") for c in calls)


def test_secure_boot_enabled_and_disabled() -> None:
    _, run = _runner(UBUNTU_RUNNER)
    boot = LinuxCollector("192.0.2.10", CREDS, runner=run).get_boot_integrity()
    assert boot.secure_boot_enabled is True

    _, run = _runner({"mokutil --sb-state": (0, "SecureBoot disabled\n")})
    boot = LinuxCollector("192.0.2.10", CREDS, runner=run).get_boot_integrity()
    assert boot.secure_boot_enabled is False


def test_missing_mokutil_is_unknown_with_a_note() -> None:
    _, run = _runner({})
    boot = LinuxCollector("192.0.2.10", CREDS, runner=run).get_boot_integrity()
    assert boot.secure_boot_enabled is None
    assert boot.notes and "Secure Boot" in boot.notes[0]


def test_each_command_runs_once() -> None:
    calls, run = _runner(UBUNTU_RUNNER)
    collector = LinuxCollector("192.0.2.10", CREDS, runner=run)
    collector.get_platform_info()
    collector.get_platform_info()
    assert len(calls) == len(set(calls))


# -- the SSH channel (fake session, no network) -----------------------------------------------


class _FakeChannel:
    def __init__(self, status: int) -> None:
        self._status = status

    def recv_exit_status(self) -> int:
        return self._status


class _FakeStdout:
    def __init__(self, text: str, status: int = 0) -> None:
        self.requested: list[int] = []
        self._data = text.encode()
        self.channel = _FakeChannel(status)

    def read(self, size: int) -> bytes:
        self.requested.append(size)
        return self._data[:size]


class _FakeSession:
    def __init__(self, stdout: _FakeStdout | None, error: Exception | None = None) -> None:
        self.stdout = stdout
        self.error = error
        self.commands: list[str] = []

    def exec_command(self, command: str, timeout: float) -> tuple[object, object, object]:
        self.commands.append(command)
        if self.error is not None:
            raise self.error
        assert self.stdout is not None
        return (None, self.stdout, None)


def _with_session(collector: LinuxCollector, session: _FakeSession) -> LinuxCollector:
    collector._client = session  # the paramiko client; only exec_command is used here
    return collector


def test_ssh_output_is_size_capped() -> None:
    stdout = _FakeStdout("x" * 10)
    session = _FakeSession(stdout)
    collector = _with_session(LinuxCollector("192.0.2.10", CREDS), session)
    assert collector._output("hostname") == "x" * 10
    assert stdout.requested == [MAX_OUTPUT_CHARS]


def test_a_nonzero_exit_reads_as_not_collected() -> None:
    session = _FakeSession(_FakeStdout("", status=1))
    collector = _with_session(LinuxCollector("192.0.2.10", CREDS), session)
    assert collector._output("mokutil --sb-state") is None


def test_a_timed_out_command_reads_as_not_collected() -> None:
    session = _FakeSession(None, error=TimeoutError("timed out"))
    collector = _with_session(LinuxCollector("192.0.2.10", CREDS), session)
    assert collector._output("ss -tln") is None


def test_connect_failure_names_only_the_exception_type() -> None:
    # Loopback, closed port: a real connect attempt that fails at once, touching nothing else.
    collector = LinuxCollector("127.0.0.1", CREDS, port=1, connect_timeout=0.5)
    with pytest.raises(CollectorConnectionError) as caught:
        collector.connect()
    assert PASSWORD not in str(caught.value)
    assert "127.0.0.1" in str(caught.value)


# -- the orchestrator's ssh method ------------------------------------------------------------


def test_the_ssh_method_now_returns_linux_platform_data() -> None:
    _, run = _runner(UBUNTU_RUNNER)

    def factory(
        address: str, creds: DeviceCredentials, vendor: str, settings: DiscoverySettings
    ) -> LinuxCollector:
        return LinuxCollector(address, creds, runner=run)

    provider = EnvCredentialProvider(
        {"NETPQC_DEVICE_USERNAME": "audit", "NETPQC_DEVICE_PASSWORD": PASSWORD}
    )
    orchestrator = DiscoveryOrchestrator(provider, collector_factory=factory)
    target = HostTarget("192.0.2.10", "linux", normalize_methods(["ssh"]))
    snapshot = orchestrator.collect_target(target)
    assert snapshot.platform.vendor == "linux"
    assert snapshot.platform.os_version == "8.9p1"
    assert snapshot.platform.distribution == "Ubuntu 22.04.5 LTS"
    assert snapshot.crypto is not None
    assert snapshot.crypto.listening_tcp_ports == [22, 53]
    assert snapshot.boot is not None
    assert snapshot.boot.secure_boot_enabled is True


# -- stored snapshots and report telemetry ----------------------------------------------------


def test_report_telemetry_carries_the_linux_facts() -> None:
    from netpqc.api.report import host_telemetry
    from netpqc.evaluators.host import HostSnapshot

    _, run = _runner(UBUNTU_RUNNER)
    collector = LinuxCollector("192.0.2.10", CREDS, runner=run)
    snapshot = HostSnapshot(
        platform=collector.get_platform_info(),
        crypto=collector.get_crypto_config(),
        boot=collector.get_boot_integrity(),
    )
    telemetry = host_telemetry(snapshot)
    assert telemetry is not None and telemetry.linux is not None
    assert telemetry.linux.distribution == "Ubuntu 22.04.5 LTS"
    assert telemetry.linux.packages["openssl (runtime)"] == "3.0.2"
    assert telemetry.linux.listening_tcp_ports == [22, 53]
    assert telemetry.linux.listening_tcp_collected is True
    assert telemetry.linux.secure_boot_enabled is True


def test_snapshots_stored_before_the_linux_fields_still_load() -> None:
    from netpqc.collectors.base import PlatformInfo

    old = PlatformInfo.model_validate(
        {"vendor": "linux", "os_name": "OpenSSH", "os_version": "8.9p1"}
    )
    assert old.distribution is None
    assert old.packages == {}


# -- caveats: fields that could not be read say so --------------------------------------------

ZIMAOS_RUNNER: dict[str, tuple[int, str]] = {
    "cat /etc/os-release": (0, 'NAME="ZimaOS"\nPRETTY_NAME="ZimaOS v1.8.0"\n'),
    "hostname": (0, "ZimaOS\n"),
    "ss -tln": (0, UBUNTU_SS),
}


def test_a_host_with_no_package_manager_says_so() -> None:
    _, run = _runner(ZIMAOS_RUNNER)
    platform = LinuxCollector("192.0.2.53", CREDS, runner=run).get_platform_info()
    assert platform.os_version is None
    assert platform.packages == {}
    assert platform.distribution == "ZimaOS v1.8.0"
    joined = " ".join(platform.notes)
    assert "Neither dpkg nor rpm answered" in joined
    assert "openssl command is not available" in joined


def test_a_package_query_that_exits_1_still_lists_the_installed_packages() -> None:
    # dpkg-query exits 1 when one named package is missing, but lists the others.
    answers = dict(UBUNTU_RUNNER)
    answers["dpkg-query -W openssh-server openssl"] = (1, "openssl\t3.0.2-0ubuntu1.18\n")
    _, run = _runner(answers)
    platform = LinuxCollector("192.0.2.10", CREDS, runner=run).get_platform_info()
    assert platform.packages["openssl"] == "3.0.2-0ubuntu1.18"
    assert platform.os_version is None
    assert any("does not report openssh-server" in n for n in platform.notes)
    assert not any("Neither" in n for n in platform.notes)


def test_a_complete_host_has_no_caveats() -> None:
    _, run = _runner(UBUNTU_RUNNER)
    assert LinuxCollector("192.0.2.10", CREDS, runner=run).get_platform_info().notes == []


def test_platform_caveats_reach_the_snapshot_notes() -> None:
    from netpqc.evaluators.collector_adapter import collect_host_snapshot

    _, run = _runner(ZIMAOS_RUNNER)
    snapshot = collect_host_snapshot(LinuxCollector("192.0.2.53", CREDS, runner=run))
    assert any("Neither dpkg nor rpm answered" in n for n in snapshot.notes)
