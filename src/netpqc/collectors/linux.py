"""Linux collector: what an ordinary (non-root) SSH login can read about a host.

Connects with the device account over SSH and runs only commands on
``core.allowlist.READ_ONLY_LINUX_COMMANDS``. It reports the distribution, the OpenSSH and
OpenSSL packages (the build matters: distributions backport), the listening TCP ports
and the Secure Boot state. It does not read ``sshd_config`` or run ``sshd -T``: both need
root, and the SSH probe already shows what the server offers on the wire.

Every value is "not collected" (None or empty, with a note) when a command fails, so a
missing tool never reads as "not configured". Command output is untrusted: it is size-capped
and parsed with fixed patterns, never evaluated.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from netpqc.collectors.base import (
    BaseCollector,
    BootIntegrity,
    CollectorAuthenticationError,
    CollectorCommandError,
    CollectorConnectionError,
    CryptoConfig,
    DeviceCredentials,
    PlatformInfo,
)
from netpqc.collectors.sshkeys import load_private_key
from netpqc.core.allowlist import ensure_read_only_linux

MAX_OUTPUT_CHARS = 64 * 1024
# (exit status, stdout). A test can pass a function with this shape instead of an SSH session.
CommandRunner = Callable[[str], tuple[int, str]]

OPENSSH_PACKAGES = ("openssh-server", "openssl")


# -- parsers (pure functions, unit tested on recorded output) ---------------------------------


def parse_os_release(text: str) -> dict[str, str]:
    """``/etc/os-release``: KEY=value lines, values optionally quoted."""
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep or not re.fullmatch(r"[A-Z_]+", key):
            continue
        fields[key] = value.strip().strip('"').strip("'")
    return fields


def distribution_name(fields: dict[str, str]) -> str | None:
    return fields.get("PRETTY_NAME") or fields.get("NAME") or None


def parse_dpkg(text: str) -> dict[str, str]:
    """``dpkg-query -W``: ``name<TAB>version`` per installed package."""
    packages: dict[str, str] = {}
    for line in text.splitlines():
        name, sep, version = line.partition("\t")
        if sep and version.strip() and re.fullmatch(r"[\w.+-]+", name.strip()):
            packages[name.strip()] = version.strip()
    return packages


def parse_rpm(text: str, names: tuple[str, ...] = OPENSSH_PACKAGES) -> dict[str, str]:
    """``rpm -q``: ``name-version-release.arch``; the name is known, so split on it."""
    packages: dict[str, str] = {}
    for line in text.splitlines():
        for name in names:
            prefix = name + "-"
            if line.startswith(prefix) and line[len(prefix) :][:1].isdigit():
                packages[name] = line[len(prefix) :].strip()
    return packages


def upstream_version(package_version: str) -> str:
    """Upstream version of a package build: ``1:8.9p1-3ubuntu0.11`` gives ``8.9p1``."""
    without_epoch = re.sub(r"^\d+:", "", package_version)
    return without_epoch.split("-", 1)[0]


def parse_openssl_version(text: str) -> str | None:
    """``openssl version``: ``OpenSSL 3.0.2 15 Mar 2022 (Library: ...)`` gives ``3.0.2``."""
    match = re.match(r"OpenSSL (\d+\.\d+\.\d+[a-z]?)", text.strip())
    return match.group(1) if match else None


def parse_ss_listening(text: str) -> list[int]:
    """TCP ports from ``ss -tln``; the local address is the fourth column."""
    ports: set[int] = set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[0] != "LISTEN":
            continue
        local = fields[3]
        port = local.rsplit(":", 1)[-1]
        if port.isdigit() and 0 < int(port) < 65536:
            ports.add(int(port))
    return sorted(ports)


def parse_secure_boot(text: str) -> bool | None:
    """``mokutil --sb-state``: enabled, disabled, or None when the answer is unclear."""
    lowered = text.lower()
    if re.search(r"secure\s*boot\s+enabled", lowered):
        return True
    if re.search(r"secure\s*boot\s+disabled", lowered):
        return False
    return None


# -- collector ---------------------------------------------------------------------------------


class LinuxCollector(BaseCollector):
    """Login collector for Linux servers (OpenSSH). Vendor key ``linux``."""

    vendor = "linux"

    def __init__(
        self,
        host: str,
        credentials: DeviceCredentials,
        *,
        port: int | None = None,
        timeout: float = 30,
        connect_timeout: float = 5,
        runner: CommandRunner | None = None,
    ) -> None:
        super().__init__(
            host, credentials, port=port, timeout=timeout, connect_timeout=connect_timeout
        )
        self._runner = runner  # tests; None means an SSH session
        self._client: Any = None
        self._cache: dict[str, tuple[int, str]] = {}

    # -- lifecycle --------------------------------------------------------------------------

    def connect(self) -> None:
        if self._runner is not None:
            return
        import paramiko

        client = paramiko.SSHClient()
        # Same trust model as the CLI and NETCONF collectors: lab hosts rarely have known keys.
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                self.host,
                port=self.port or 22,
                username=self.credentials.username,
                password=self.credentials.password_for_ssh(),  # None with a key: one attempt
                pkey=load_private_key(self.credentials),
                timeout=self.connect_timeout,
                auth_timeout=self.connect_timeout,
                banner_timeout=self.connect_timeout,
                look_for_keys=False,
                allow_agent=False,
            )
        except paramiko.AuthenticationException:
            client.close()
            raise CollectorAuthenticationError(
                f"Authentication to {self.host} failed for user {self.credentials.username!r}; "
                "the login is not retried"
            ) from None
        except Exception as exc:  # paramiko raises many types; keep the reason, not secrets
            client.close()
            raise CollectorConnectionError(
                f"SSH login to {self.host} failed: {type(exc).__name__}"
            ) from None
        self._client = client

    def disconnect(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    # -- commands ---------------------------------------------------------------------------

    def _run(self, command: str) -> tuple[int, str]:
        """Run one allowlisted command, once. (exit status, stdout), stdout size-capped."""
        ensure_read_only_linux(command)
        if command in self._cache:
            return self._cache[command]
        if self._runner is not None:
            result = self._runner(command)
        else:
            if self._client is None:
                raise CollectorConnectionError("not connected")
            try:
                _, stdout, _ = self._client.exec_command(command, timeout=self.timeout)
                text = stdout.read(MAX_OUTPUT_CHARS).decode("utf-8", errors="replace")
                result = (stdout.channel.recv_exit_status(), text)
            except Exception as exc:  # a timeout or a closed channel: this command failed
                raise CollectorCommandError(f"{command!r}: {type(exc).__name__}") from None
        self._cache[command] = result
        return result

    def _listing(self, command: str) -> str | None:
        """Stdout of a package query. Exit 1 means one named package is not installed; the
        rest are still listed. None means the tool is missing or the command failed."""
        try:
            status, text = self._run(command)
        except CollectorCommandError:
            return None
        return text if status in (0, 1) else None

    def _output(self, command: str) -> str | None:
        """Stdout of a command that succeeded, else None (the tool is missing or refused).

        A refused command (not on the allowlist) is a bug and still raises.
        """
        try:
            status, text = self._run(command)
        except CollectorCommandError:
            return None
        return text if status == 0 else None

    # -- BaseCollector ----------------------------------------------------------------------

    def get_platform_info(self) -> PlatformInfo:
        notes: list[str] = []
        os_release = self._output("cat /etc/os-release")
        if os_release is None:
            notes.append("OS release not readable (/etc/os-release).")
        fields = parse_os_release(os_release) if os_release else {}

        packages: dict[str, str] = {}
        listing = self._listing("dpkg-query -W openssh-server openssl")
        if listing is not None:
            packages = parse_dpkg(listing)
        else:
            listing = self._listing("rpm -q openssh-server openssl")
            if listing is not None:
                packages = parse_rpm(listing)
        if listing is None:
            notes.append(
                "Neither dpkg nor rpm answered, so OpenSSH and OpenSSL package versions are "
                "unknown. Nearly every Linux server has one of them; check this host's package "
                "manager. The SSH probe banner may still show the OpenSSH version."
            )
        for name in OPENSSH_PACKAGES:
            if listing is not None and name not in packages:
                notes.append(f"The package manager does not report {name}.")

        openssl = self._output("openssl version")
        version = parse_openssl_version(openssl) if openssl else None
        if version:
            packages["openssl (runtime)"] = version
        else:
            notes.append(
                "The openssl command is not available, so the OpenSSL runtime version is unknown."
            )

        ssh_package = packages.get("openssh-server")
        hostname = self._output("hostname")
        return PlatformInfo(
            vendor=self.vendor,
            hostname=hostname.strip() if hostname and hostname.strip() else None,
            # "OpenSSH" keeps the rules matching: the Linux rules select on it (see linux.yaml).
            os_name="OpenSSH",
            os_version=upstream_version(ssh_package) if ssh_package else None,
            distribution=distribution_name(fields),
            packages=packages,
            notes=notes,
        )

    def get_crypto_config(self) -> CryptoConfig:
        listening = self._output("ss -tln")
        return CryptoConfig(
            ssh=None,  # sshd settings need root (sshd -T); the SSH probe shows what is offered
            tls_collected=False,
            notes=[
                "sshd configuration needs root and was not read; the SSH probe shows the "
                "key exchange, host key and cipher lists the server offers."
            ],
            listening_tcp_ports=parse_ss_listening(listening) if listening is not None else [],
            listening_tcp_collected=listening is not None,
        )

    def get_boot_integrity(self) -> BootIntegrity:
        state = self._output("mokutil --sb-state")
        if state is None:
            return BootIntegrity(
                notes=["Secure Boot state not readable without privilege or mokutil missing."]
            )
        return BootIntegrity(secure_boot_enabled=parse_secure_boot(state))


__all__ = [
    "LinuxCollector",
    "distribution_name",
    "parse_dpkg",
    "parse_openssl_version",
    "parse_os_release",
    "parse_rpm",
    "parse_secure_boot",
    "parse_ss_listening",
    "upstream_version",
]
