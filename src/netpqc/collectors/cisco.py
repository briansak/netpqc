"""Cisco IOS / IOS-XE collector built on Netmiko.

Parsing is done with plain regular expressions, so no TextFSM or ntc-templates
dependency is needed. The parsers are pure functions that take command output
and are easy to unit test.

Pass ``mock=True`` to use canned output instead of connecting to a device.
"""

from __future__ import annotations

import base64
import contextlib
import math
import re
import struct
import threading

from netmiko import (
    BaseConnection,
    ConnectHandler,
    NetmikoAuthenticationException,
    NetmikoTimeoutException,
)

from netpqc.collectors._cisco_samples import MOCK_OUTPUTS
from netpqc.collectors.base import (
    BaseCollector,
    BootIntegrity,
    CollectorAuthenticationError,
    CollectorCommandError,
    CollectorConnectionError,
    CryptoConfig,
    DeviceCredentials,
    Neighbor,
    PlatformInfo,
    ProtocolCollection,
    SignedComponent,
    SSHConfig,
)
from netpqc.collectors.cisco_protocols import (
    KeyChain,
    parse_aaa_servers,
    parse_bgp_neighbors,
    parse_key_chains,
    parse_macsec,
    parse_snmp_communities,
    parse_snmp_users,
)
from netpqc.collectors.sshkeys import load_private_key
from netpqc.core.allowlist import ensure_read_only
from netpqc.core.observations import ProtocolConfig

# IOS reports errors in-band (for example "% Invalid input detected at '^'
# marker."). Informational lines also start with "% " (such as "% Key pair was
# generated at: ..."), so only known error messages count.
_ERROR_MARKER = re.compile(
    r"^% ?(Invalid input|Incomplete command|Ambiguous command|Unknown command|"
    r"Unrecognized command)",
    re.MULTILINE | re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Parsers (pure functions)
# ---------------------------------------------------------------------------


def parse_show_version(output: str) -> PlatformInfo:
    """Parse ``show version`` output into a PlatformInfo."""
    is_xe = "IOS XE" in output or "IOS-XE" in output

    # "Cisco IOS XE Software, Version 17.03.04" or
    # "Cisco IOS Software, ... Version 15.2(4)E10, RELEASE SOFTWARE"
    version = None
    if m := re.search(r"^Cisco IOS XE Software, Version (\S+)", output, re.MULTILINE):
        version = m.group(1)
    elif m := re.search(r"\bVersion ([\w.()]+)", output):
        version = m.group(1)

    hostname = uptime = None
    if m := re.search(r"^(\S+) uptime is (.+)$", output, re.MULTILINE):
        hostname, uptime = m.group(1), m.group(2).strip()

    model = None
    if m := re.search(r"^cisco (\S+) .*processor", output, re.MULTILINE | re.IGNORECASE):
        model = m.group(1)

    serial = None
    if m := re.search(r"^Processor board ID (\S+)", output, re.MULTILINE):
        serial = m.group(1)

    image = None
    if m := re.search(r'^System image file is "([^"]+)"', output, re.MULTILINE):
        image = m.group(1)

    return PlatformInfo(
        vendor="cisco",
        hostname=hostname,
        model=model,
        os_name="IOS-XE" if is_xe else "IOS",
        os_version=version,
        serial_number=serial,
        uptime=uptime,
        system_image=image,
    )


def _csv_field(output: str, label: str) -> list[str]:
    """Extract a comma separated list from a line such as 'Label:a,b,c'."""
    m = re.search(rf"^{re.escape(label)}\s*:\s*(.*)$", output, re.MULTILINE | re.IGNORECASE)
    if not m:
        return []
    return [item.strip() for item in m.group(1).split(",") if item.strip()]


def parse_show_ip_ssh(output: str) -> tuple[SSHConfig, list[str]]:
    """Parse ``show ip ssh`` output.

    Returns the SSHConfig and a list of notes about anything missing.
    """
    notes: list[str] = []

    enabled = False
    version = None
    if m := re.search(r"^SSH (Enabled|Disabled)\s*-\s*version (\S+)", output, re.MULTILINE):
        enabled = m.group(1) == "Enabled"
        version = m.group(2)
    else:
        notes.append("Could not determine SSH state from 'show ip ssh'.")

    min_dh = None
    if m := re.search(r"Minimum expected Diffie Hellman key size\s*:\s*(\d+)", output):
        min_dh = int(m.group(1))

    config = SSHConfig(
        enabled=enabled,
        protocol_version=version,
        kex_algorithms=_csv_field(output, "KEX Algorithms"),
        host_key_algorithms=_csv_field(output, "Hostkey Algorithms"),
        encryption_algorithms=_csv_field(output, "Encryption Algorithms"),
        mac_algorithms=_csv_field(output, "MAC Algorithms"),
        min_dh_key_size=min_dh,
    )

    if enabled and not config.kex_algorithms:
        notes.append(
            "Device did not report KEX algorithms; older IOS releases do not list them, "
            "so the defaults for this release apply."
        )
    return config, notes


def _der_element(data: bytes, pos: int) -> tuple[int, int, int]:
    """Return (tag, value_start, value_end) of the DER element at ``pos``."""
    tag, length = data[pos], data[pos + 1]
    pos += 2
    if length & 0x80:
        size = length & 0x7F
        if not 0 < size <= 4:
            raise ValueError("unsupported DER length")
        length = int.from_bytes(data[pos : pos + size], "big")
        pos += size
    end = pos + length
    if end > len(data):
        raise ValueError("truncated DER")
    return tag, pos, end


def _rsa_bits_from_der(data: bytes) -> int | None:
    """Modulus size of a DER RSA public key (SubjectPublicKeyInfo or PKCS#1)."""
    sequence, integer, bit_string = 0x30, 0x02, 0x03
    try:
        tag, start, _ = _der_element(data, 0)
        if tag != sequence:
            return None
        tag, first, first_end = _der_element(data, start)
        if tag == integer:  # PKCS#1 RSAPublicKey: the modulus comes first
            return int.from_bytes(data[first:first_end], "big").bit_length()
        if tag != sequence:  # expected the AlgorithmIdentifier
            return None
        tag, bits_start, bits_end = _der_element(data, first_end)
        if tag != bit_string:
            return None
        inner = data[bits_start + 1 : bits_end]  # skip the "unused bits" byte
        tag, inner_start, _ = _der_element(inner, 0)
        if tag != sequence:
            return None
        tag, mod_start, mod_end = _der_element(inner, inner_start)
        if tag != integer:
            return None
        return int.from_bytes(inner[mod_start:mod_end], "big").bit_length()
    except (IndexError, ValueError):
        return None


def parse_ssh_key_name(show_ip_ssh: str) -> str | None:
    """Name of the RSA key pair SSH uses, from the 'IOS Keys in SECSH format' line."""
    m = re.search(r"IOS Keys in SECSH format\(ssh-rsa, base64 encoded\):[ \t]*(\S+)", show_ip_ssh)
    return m.group(1) if m else None


def parse_mypubkey_rsa_bits(output: str, key_name: str | None = None) -> int | None:
    """RSA modulus size from ``show crypto key mypubkey rsa``.

    Picks the key named ``key_name`` if present, otherwise the first key that
    is not a ".server" encryption key, otherwise the first key.
    """
    keys: list[tuple[str, int | None]] = []
    for block in re.split(r"^(?=Key name:)", output, flags=re.MULTILINE):
        name = re.match(r"Key name:\s*(\S+)", block)
        data = re.search(
            r"Key Data:[ \t]*\n((?:[ \t]*[0-9A-Fa-f]+(?:[ \t]+[0-9A-Fa-f]+)*[ \t]*\n?)+)", block
        )
        if not name or not data:
            continue
        try:
            raw = bytes.fromhex(re.sub(r"\s", "", data.group(1)))
        except ValueError:
            continue
        keys.append((name.group(1), _rsa_bits_from_der(raw)))

    if not keys:
        return None
    by_name = dict(keys)
    if key_name in by_name:
        return by_name[key_name]
    general = [bits for name, bits in keys if not name.endswith(".server")]
    return general[0] if general else keys[0][1]


def parse_secsh_rsa_bits(show_ip_ssh: str) -> int | None:
    """RSA modulus size from the 'ssh-rsa AAAA...' key printed by ``show ip ssh``."""
    m = re.search(r"^ssh-rsa\s+([A-Za-z0-9+/=]+)", show_ip_ssh, re.MULTILINE)
    if not m:
        return None
    try:
        blob = base64.b64decode(m.group(1), validate=True)
        fields: list[bytes] = []
        pos = 0
        for _ in range(3):  # string "ssh-rsa", mpint e, mpint n
            (length,) = struct.unpack(">I", blob[pos : pos + 4])
            fields.append(blob[pos + 4 : pos + 4 + length])
            pos += 4 + length
    except (ValueError, struct.error):
        return None
    if fields[0] != b"ssh-rsa" or not fields[2]:
        return None
    return int.from_bytes(fields[2], "big").bit_length()


def parse_cdp_neighbors_detail(output: str) -> list[Neighbor]:
    """Parse ``show cdp neighbors detail``. "% CDP is not enabled" yields []."""
    neighbors: list[Neighbor] = []
    for block in re.split(r"^-{5,}\s*$", output, flags=re.MULTILINE):
        device = re.search(r"^Device ID:\s*(\S+)", block, re.MULTILINE)
        if not device:
            continue
        address = re.search(r"^\s*IP(?:v6)? address:\s*(\S+)", block, re.MULTILINE)
        platform = re.search(r"^Platform:\s*([^,\n]+)", block, re.MULTILINE)
        ports = re.search(
            r"^Interface:\s*([^,\n]+),\s*Port ID \(outgoing port\):\s*(\S+)",
            block,
            re.MULTILINE,
        )
        software = re.search(r"^Version\s*:\s*\n(.+)$", block, re.MULTILINE)
        neighbors.append(
            Neighbor(
                protocol="cdp",
                device_id=device.group(1),
                address=address.group(1) if address else None,
                platform=platform.group(1).strip() if platform else None,
                local_interface=ports.group(1).strip() if ports else None,
                remote_interface=ports.group(2) if ports else None,
                software=software.group(1).strip() if software else None,
            )
        )
    return neighbors


_PROCESS_UNAVAILABLE = re.compile(r"not responding or is otherwise unavailable", re.IGNORECASE)
_LONG_HEX = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_MAINBOARD_AUTH = re.compile(r"^\s*Mainboard Authentication\s*:\s*(\S.*?)\s*$", re.MULTILINE)


def parse_platform_integrity(output: str) -> bool | None:
    """Did ``show platform integrity`` report boot measurements?

    True when the output carries boot hashes (long hex values); False when the platform says
    it failed to read them ("Boot 0 hash: failed to get boot 0 hash", seen on a virtual
    Catalyst 9000); None when the output is neither (not understood: nothing is concluded).
    """
    if _LONG_HEX.search(output):
        return True
    if re.search(r"failed to get", output, re.IGNORECASE):
        return False
    return None


def parse_hardware_authentication(output: str) -> bool | None:
    """Hardware (trust anchor) authentication from ``show platform hardware authentication
    status``: True when every switch reports "Passed", False when any reports "Not Available",
    None for anything else (including a stack that mixes other values), so nothing is guessed.

    "Not Available" was captured from a virtual Catalyst 9000 (C9KV) and "Passed" from a
    physical Catalyst 9200CX, both on IOS-XE; other platforms may word it differently.
    """
    values = [v.lower() for v in _MAINBOARD_AUTH.findall(output)]
    if not values:
        return None
    if any(v == "not available" for v in values):
        return False
    if all(v == "passed" for v in values):
        return True
    return None


# ---------------------------------------------------------------------------
# (continued) Software authenticity


_BLOCK_HEADER = re.compile(r"^(?P<title>[^\n]+)\n-{3,}[ \t]*$", re.MULTILINE)


def _software_blocks(output: str) -> list[tuple[str, str]]:
    """(name, text) for each signed part. A part starts with a title line followed by a
    dashed underline ("PACKAGE cisco9k-rpbase....pkg", "ROMMON", "SYSTEM IMAGE"); output with
    no such titles is one unnamed part."""
    headers = list(_BLOCK_HEADER.finditer(output))
    if not headers:
        return [("image", output)]
    blocks = []
    for index, header in enumerate(headers):
        end = headers[index + 1].start() if index + 1 < len(headers) else len(output)
        title = re.sub(r"^PACKAGE\s+", "", header.group("title").strip())
        blocks.append((title, output[header.end() : end]))
    return blocks


def _block_field(text: str, label: str) -> str | None:
    m = re.search(rf"^\s*{re.escape(label)}\s*:\s*(\S.*)$", text, re.MULTILINE)
    return m.group(1).strip() if m else None


def parse_software_authenticity(output: str) -> BootIntegrity:
    """Parse ``show software authenticity running`` into every signed part.

    Each part keeps its own signature. On IOS-XE 26.2.1 and later, dual-signed packages show
    ``Signature Algorithm : MLDSA`` with ``MLDSA Variant : 87``, which is normalized to
    ``MLDSA87``; ROMMON shows LMS with its mode; the Microloader is checked by a hardware
    anchor with HMAC, which is not a public-key signature.
    """
    if _PROCESS_UNAVAILABLE.search(output) and "Signature Algorithm" not in output:
        # Seen on a virtual Catalyst 9000 (IOS-XE 17.15.1): the command exists but the
        # process behind it does not run.
        return BootIntegrity(
            notes=["The device reported 'show software authenticity running' unavailable."]
        )

    components: list[SignedComponent] = []
    for name, text in _software_blocks(output):
        algorithm = _block_field(text, "Signature Algorithm")
        if algorithm is None:
            continue
        variant = _block_field(text, "MLDSA Variant") or _block_field(text, "LMS Mode")
        if algorithm.upper() == "MLDSA" and variant:
            algorithm = f"MLDSA{variant}"
        components.append(
            SignedComponent(
                name=name,
                image_type=_block_field(text, "Image type"),
                signature_algorithm=algorithm,
                variant=variant,
                hash_algorithm=_block_field(text, "Hash Algorithm"),
                signer=_block_field(text, "Common Name"),
                verifier=_block_field(text, "Verifier Name"),
            )
        )
    if not components:
        return BootIntegrity(
            notes=["Image signature details were not found in 'show software authenticity'."]
        )

    # The system image is the part that describes the running software; fall back to the first.
    system = next((c for c in components if c.name == "SYSTEM IMAGE"), components[0])
    return BootIntegrity(
        image_signed=True,
        signature_algorithm=system.signature_algorithm,
        hash_algorithm=system.hash_algorithm,
        signer=system.signer,
        components=components,
    )


# ---------------------------------------------------------------------------
# Collector
# ---------------------------------------------------------------------------


class CiscoCollector(BaseCollector):
    """Collector for Cisco IOS and IOS-XE devices over SSH."""

    vendor = "cisco"

    def __init__(
        self,
        host: str,
        credentials: DeviceCredentials,
        *,
        port: int | None = None,
        timeout: float = 30,
        connect_timeout: float = 5,
        mock: bool = False,
    ) -> None:
        super().__init__(
            host, credentials, port=port, timeout=timeout, connect_timeout=connect_timeout
        )
        self.mock = mock
        self._conn: BaseConnection | None = None
        self._connected = False
        self._aborted = threading.Event()

    # -- lifecycle ---------------------------------------------------------

    def connect(self) -> None:
        if self._connected:
            return
        if self.mock:
            self._connected = True
            return

        creds = self.credentials
        params: dict[str, object] = {
            "device_type": "cisco_ios",  # also covers IOS-XE
            "host": self.host,
            "username": creds.username,
            "port": self.port or 22,
            # TCP connect, SSH banner and authentication: each bounded by connect_timeout.
            "conn_timeout": self.connect_timeout,
            "auth_timeout": self.connect_timeout,
            "banner_timeout": self.connect_timeout,
            # Every read, blocking channel call and session lock wait: bounded by the
            # command timeout instead of Netmiko's larger defaults (20 s, 60 s, 100 s).
            "read_timeout_override": self.timeout,
            "blocking_timeout": self.timeout,
            "session_timeout": self.timeout,
            "timeout": math.ceil(self.timeout),
        }
        password = creds.password_for_ssh()  # None with a key: one method, one attempt
        if password is not None:
            params["password"] = password
        pkey = load_private_key(creds)  # PrivateKeyError: not a connection problem, no retry
        if pkey is not None:
            # Offer only the supplied key: never search ~/.ssh or the SSH agent.
            params.update(pkey=pkey, use_keys=False, allow_agent=False)
        if creds.enable_secret:
            params["secret"] = creds.enable_secret.get_secret_value()

        try:
            conn = ConnectHandler(**params)
            if creds.enable_secret:
                try:
                    conn.enable()
                except ValueError:  # Netmiko: the enable secret was refused
                    conn.disconnect()
                    raise CollectorAuthenticationError(
                        f"The enable secret was refused by {self.host}; the login is not retried"
                    ) from None
        except NetmikoAuthenticationException:
            raise CollectorAuthenticationError(
                f"Authentication to {self.host} failed for user {creds.username!r}; "
                "the login is not retried"
            ) from None
        except NetmikoTimeoutException as exc:
            raise CollectorConnectionError(f"Cannot connect to {self.host}: {exc}") from exc
        except OSError as exc:
            raise CollectorConnectionError(f"Network error for {self.host}: {exc}") from exc

        self._conn = conn
        self._connected = True
        if self._aborted.is_set():  # aborted while the connection was being set up
            self.disconnect()
            raise CollectorConnectionError(f"Collection from {self.host} was aborted")

    def abort(self) -> None:
        self._aborted.set()
        conn = self._conn
        client = getattr(conn, "remote_conn_pre", None) if conn is not None else None
        if client is not None:
            # Closing the paramiko client makes a blocked read end within one
            # read timeout; the aborted flag stops any further command.
            with contextlib.suppress(Exception):
                client.close()

    def disconnect(self) -> None:
        if self._conn is not None:
            self._conn.disconnect()
            self._conn = None
        self._connected = False

    # -- helpers -----------------------------------------------------------

    def _run(self, command: str) -> str:
        """Run one command and return its output.

        Raises:
            CommandNotAllowedError: if the command is not on the read-only allowlist.
            CollectorConnectionError: if connect() has not been called.
            CollectorCommandError: if the device reports an error.
        """
        ensure_read_only(command)
        if self._aborted.is_set():
            raise CollectorConnectionError(f"Collection from {self.host} was aborted")
        if not self._connected:
            raise CollectorConnectionError("Not connected; call connect() first.")

        if self.mock:
            output = MOCK_OUTPUTS.get(command, "% Invalid input detected at '^' marker.")
        else:
            assert self._conn is not None
            output = str(self._conn.send_command(command, read_timeout=self.timeout))

        if _ERROR_MARKER.search(output):
            raise CollectorCommandError(
                f"{self.host}: command {command!r} failed: {output.strip()}"
            )
        return output

    # -- data gathering ----------------------------------------------------

    def get_platform_info(self) -> PlatformInfo:
        return parse_show_version(self._run("show version"))

    def get_crypto_config(self) -> CryptoConfig:
        show_ip_ssh = self._run("show ip ssh")
        ssh, notes = parse_show_ip_ssh(show_ip_ssh)
        if ssh.enabled:
            bits = self._host_key_bits(show_ip_ssh, notes)
            ssh = ssh.model_copy(update={"host_key_bits": bits})
        # TLS and IPsec collection are not implemented yet for Cisco.
        notes.append("TLS and IPsec collection not implemented for Cisco yet.")
        return CryptoConfig(ssh=ssh, notes=notes)

    def _host_key_bits(self, show_ip_ssh: str, notes: list[str]) -> int | None:
        """RSA host key size: 'show crypto key mypubkey rsa' first, then 'show ip ssh'."""
        bits = None
        try:
            output = self._run("show crypto key mypubkey rsa")
            bits = parse_mypubkey_rsa_bits(output, parse_ssh_key_name(show_ip_ssh))
        except CollectorCommandError:
            notes.append("'show crypto key mypubkey rsa' is not supported on this device.")
        if bits is None:
            bits = parse_secsh_rsa_bits(show_ip_ssh)
        if bits is None:
            notes.append("RSA host key size could not be determined.")
        return bits

    def _try(self, command: str, notes: list[str]) -> str | None:
        """Output of ``command``, or None (with a note) when the device rejects it."""
        try:
            return self._run(command)
        except CollectorCommandError:
            # Not every platform or release supports every command.
            notes.append(f"'{command}' is not supported on this device.")
            return None

    def get_boot_integrity(self) -> BootIntegrity:
        notes: list[str] = []
        authenticity = self._try("show software authenticity running", notes)
        if authenticity is None:
            result = BootIntegrity()
        else:
            result = parse_software_authenticity(authenticity)

        # Trust anchor: from the hardware authentication status only.
        status = self._try("show platform hardware authentication status", notes)
        if status is not None:
            result.trust_anchor_present = parse_hardware_authentication(status)
            if result.trust_anchor_present is None:
                notes.append("Hardware authentication status was not understood; left unknown.")
            elif not result.trust_anchor_present:
                notes.append("The platform reports its hardware authentication as 'Not Available'.")

        # Secure Boot: no command states it directly, so it is derived. Present when the
        # hardware passed authentication and the platform reports boot measurements; missing
        # when it gives neither. Anything in between (measurements without a passed trust
        # anchor, or an anchor without measurements) stays unknown.
        integrity = self._try("show platform integrity", notes)
        measured = parse_platform_integrity(integrity) if integrity is not None else None
        if measured is False and result.trust_anchor_present is False:
            result.secure_boot_enabled = False
            notes.append("'show platform integrity' returned no boot measurements.")
        elif measured is True and result.trust_anchor_present is True:
            result.secure_boot_enabled = True
            notes.append(
                "Secure Boot is read as present: hardware authentication passed and "
                "'show platform integrity' reports boot measurements. No command states it "
                "directly."
            )
        elif measured is True:
            notes.append(
                "Boot measurements are present, but the trust anchor did not pass; Secure Boot "
                "left unknown."
            )
        result.notes.extend(notes)
        result.notes.append("Image signature validity is not verified; reported as unknown.")
        return result

    def get_neighbors(self) -> list[Neighbor]:
        # Imported here: discovery imports the collectors package.
        from netpqc.discovery.lldp import parse_lldp_neighbors_detail

        neighbors: list[Neighbor] = []
        try:
            neighbors += parse_cdp_neighbors_detail(self._run("show cdp neighbors detail"))
        except CollectorCommandError:
            pass
        try:
            neighbors += parse_lldp_neighbors_detail(self._run("show lldp neighbors detail"))
        except CollectorCommandError:
            pass  # LLDP disabled or unsupported
        return neighbors

    def get_protocol_configs(self) -> ProtocolCollection:
        """SNMP, BGP authentication, MACsec, RADIUS and TACACS+, read from the configuration.

        A command the device rejects is noted and skipped, so one unsupported
        feature does not hide the others. A command that succeeds with no output
        means the feature is not configured.
        """
        configs: list[ProtocolConfig] = []
        notes: list[str] = []
        key_chains: dict[str, KeyChain] | None = None

        def run(command: str) -> str | None:
            try:
                return self._run(command)
            except CollectorCommandError:
                notes.append(f"'{command}' is not supported on this device; not graded.")
                return None

        def chains() -> dict[str, KeyChain]:
            nonlocal key_chains
            if key_chains is None:
                key_chains = parse_key_chains(run("show running-config | section ^key chain") or "")
            return key_chains

        users = run("show snmp user")
        if users is not None:
            groups = ""
            try:
                groups = self._run("show snmp group")
            except CollectorCommandError:
                notes.append("SNMP groups not readable; SNMPv3 levels come from the users.")
            configs += parse_snmp_users(users, groups)
        communities = run("show running-config | include ^snmp-server community")
        if communities is not None:
            configs += parse_snmp_communities(communities)

        bgp = run("show running-config | section ^router bgp")
        if bgp:
            configs += parse_bgp_neighbors(bgp, chains())

        macsec = run(
            "show running-config | include ^interface|^mka policy|^ mka policy|macsec"
            "|mka pre-shared-key"
        )
        if macsec:
            found, macsec_notes = parse_macsec(macsec, chains())
            configs += found
            notes += macsec_notes

        aaa = run("show running-config | section ^radius|^tacacs")
        if aaa:
            configs += parse_aaa_servers(aaa)
        return ProtocolCollection(configs=configs, notes=notes)
