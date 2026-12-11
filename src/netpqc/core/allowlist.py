"""Allowlist of read-only device commands.

Collectors must call ``ensure_read_only`` before sending any command, so a bug
or a malicious contribution cannot push configuration to a device. Matching is
exact after normalizing case and whitespace; prefixes and arguments beyond the
listed form are rejected.

This module has no netpqc imports so collectors can use it without import cycles.
"""

from __future__ import annotations

READ_ONLY_COMMANDS: frozenset[str] = frozenset(
    {
        # Cisco IOS / IOS-XE
        "show version",
        "show ip ssh",
        "show crypto key mypubkey rsa",
        "show software authenticity running",
        "show platform integrity",
        "show platform hardware authentication status",
        "show cdp neighbors detail",
        "show lldp neighbors detail",
        # Protocols read from configuration. The filtered running-config output can
        # hold obfuscated keys or community strings; parsers discard them on read.
        "show snmp user",
        "show snmp group",
        "show running-config | include ^snmp-server community",
        "show running-config | section ^router bgp",
        "show running-config | section ^key chain",
        "show running-config | include ^interface|^mka policy|^ mka policy|macsec"
        "|mka pre-shared-key",
        "show running-config | section ^radius|^tacacs",
    }
)

# Linux hosts, reached over SSH with a normal (non-root) account. Every command here reads
# state and needs no privilege: `sshd -T` and process names in `ss` need root, so they are
# not listed. Output is untrusted; the Linux collector parses it defensively.
READ_ONLY_LINUX_COMMANDS: frozenset[str] = frozenset(
    {
        "cat /etc/os-release",
        "hostname",
        "dpkg-query -W openssh-server openssl",  # Debian and Ubuntu
        "rpm -q openssh-server openssl",  # RHEL-family
        "openssl version",
        "ss -tln",  # listening TCP sockets, addresses and ports only
        "mokutil --sb-state",  # Secure Boot state; "unknown" when not readable
    }
)

# NETCONF operations a collector may send (RFC 6241). Everything else, such as
# edit-config, copy-config, lock or commit, is refused before it is sent.
READ_ONLY_NETCONF_OPERATIONS: frozenset[str] = frozenset({"get", "get-config", "close-session"})
# RESTCONF: GET only, and only under these path prefixes.
READ_ONLY_RESTCONF_PREFIXES: tuple[str, ...] = ("/restconf/data/", "/.well-known/host-meta")


class CommandNotAllowedError(PermissionError):
    """A collector tried to send a command that is not on the read-only allowlist."""


def normalize_command(command: str) -> str:
    return " ".join(command.lower().split())


def ensure_read_only(command: str) -> str:
    """Return the command unchanged if it is allowlisted; raise otherwise."""
    if normalize_command(command) not in READ_ONLY_COMMANDS or "\n" in command:
        raise CommandNotAllowedError(f"Command is not on the read-only allowlist: {command!r}")
    return command


def ensure_read_only_linux(command: str) -> str:
    """Return the Linux command unchanged if it is exactly an allowlisted entry; raise otherwise.

    Exact match on purpose: Linux commands are case-sensitive, so the text checked is the text sent.
    """
    if command not in READ_ONLY_LINUX_COMMANDS:
        raise CommandNotAllowedError(f"Command is not on the Linux allowlist: {command!r}")
    return command


def ensure_read_only_netconf(operation: str) -> str:
    """``operation`` is the local name of the element inside <rpc>."""
    if operation not in READ_ONLY_NETCONF_OPERATIONS:
        raise CommandNotAllowedError(f"NETCONF operation is not read-only: {operation!r}")
    return operation


def ensure_read_only_restconf(method: str, path: str) -> str:
    if method.upper() != "GET" or not path.startswith(READ_ONLY_RESTCONF_PREFIXES):
        raise CommandNotAllowedError(f"RESTCONF request is not read-only: {method} {path}")
    resource, _, query = path.partition("?")
    params = [p.split("=", 1)[0] for p in query.split("&") if p]
    if ".." in resource or any(p not in ("content", "depth", "fields") for p in params):
        raise CommandNotAllowedError(f"RESTCONF path is not allowed: {path}")
    return path
