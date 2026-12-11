"""Parsers for protocols that Cisco devices only show in configuration.

SNMP, BGP authentication, MACsec/MKA, RADIUS and TACACS+ leave nothing on the wire
that a scan can see, so they are read from the device and turned into the
``ProtocolConfig`` vocabulary of ``config_protocols`` in standards/catalog.yaml.

Every function is pure: command output in, models out. The output can hold
obfuscated keys, passwords and community strings (``key 7 ...``, ``password 7 ...``,
``snmp-server community ...``). The parsers match only the lines they need, so
those values are never copied into a model, a note or a log line. Only a key's
length in bits is kept, and only when the configuration fixes it (the MKA CAK
length follows the CMAC algorithm).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from netpqc.core.observations import ProtocolConfig

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

_SAFE_VALUE = re.compile(r"[^a-z0-9._-]")


def _value(raw: str) -> str:
    """A setting value from device text: lowercase, and nothing that is not a plain token."""
    return _SAFE_VALUE.sub("", raw.strip().lower())[:40]


def _is_address(token: str) -> bool:
    try:
        ipaddress.ip_address(token)
    except ValueError:
        return False
    return True


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


# ---------------------------------------------------------------------------
# SNMP
# ---------------------------------------------------------------------------

_SNMP_AUTH = {
    "md5": "md5",
    "sha": "sha1",
    "sha1": "sha1",
    "sha224": "sha224",
    "sha256": "sha256",
    "sha384": "sha384",
    "sha512": "sha512",
}
_SNMP_PRIV = {
    "des": "des",
    "3des": "3des",
    "aes": "aes128",
    "aes128": "aes128",
    "aes192": "aes192",
    "aes256": "aes256",
}
_SNMP_LEVEL_ORDER = ("noauth", "auth", "priv")
_SNMP_USER = re.compile(r"^\s*User name:\s*(\S+)", re.IGNORECASE)
_SNMP_GROUP = re.compile(
    r"^\s*groupname:\s*(\S+)\s+security model:\s*(v1|v2c|v3)\b\s*(noauth|auth|priv)?",
    re.IGNORECASE,
)


def _snmp_groups(show_snmp_group: str) -> dict[str, str]:
    """Weakest security level each SNMPv3 group accepts.

    Groups for v1 and v2c are skipped on purpose: on IOS their names can be the
    community strings themselves.
    """
    levels: dict[str, str] = {}
    for line in show_snmp_group.splitlines():
        match = _SNMP_GROUP.match(line)
        if not match or match.group(2).lower() != "v3":
            continue
        name, level = match.group(1), (match.group(3) or "noauth").lower()
        known = levels.get(name)
        if known is None or _SNMP_LEVEL_ORDER.index(level) < _SNMP_LEVEL_ORDER.index(known):
            levels[name] = level
    return levels


def parse_snmp_users(show_snmp_user: str, show_snmp_group: str = "") -> list[ProtocolConfig]:
    """SNMPv3 users from ``show snmp user``, with their group's level from ``show snmp group``.

    A group that accepts ``noauth`` makes the user usable without authentication,
    whatever algorithms the user has, so the group's level wins when it is known.
    """
    groups = _snmp_groups(show_snmp_group)
    configs: list[ProtocolConfig] = []
    block: dict[str, str] = {}

    def flush() -> None:
        if "name" not in block:
            return
        auth = _SNMP_AUTH.get(block.get("auth", "none").lower(), "")
        if not auth and block.get("auth", "none").lower() not in ("none", ""):
            auth = _value(block["auth"])
        priv = _SNMP_PRIV.get(block.get("priv", "none").lower(), "")
        if not priv and block.get("priv", "none").lower() not in ("none", ""):
            priv = _value(block["priv"])
        capability = "priv" if priv else "auth" if auth else "noauth"
        level = groups.get(block.get("group", ""), capability)
        settings = {"version": "v3", "level": level}
        if auth:
            settings["auth"] = auth
        if priv:
            settings["priv"] = priv
        configs.append(
            ProtocolConfig(
                protocol="snmp", service=f"user {block['name']}"[:200], settings=settings
            )
        )

    for line in show_snmp_user.splitlines():
        user = _SNMP_USER.match(line)
        if user:
            flush()
            block = {"name": user.group(1)}
            continue
        label, _, rest = line.partition(":")
        key = label.strip().lower()
        if key == "authentication protocol":
            block["auth"] = rest.strip()
        elif key == "privacy protocol":
            block["priv"] = rest.strip()
        elif key == "group-name":
            block["group"] = rest.strip()
    flush()
    return configs


_SNMP_COMMUNITY = re.compile(r"^\s*snmp-server community\s+\S+(?P<rest>.*)$", re.IGNORECASE)


def parse_snmp_communities(output: str) -> list[ProtocolConfig]:
    """SNMPv1/v2c communities. The community string is a password and is dropped."""
    configs: list[ProtocolConfig] = []
    for line in output.splitlines():
        match = _SNMP_COMMUNITY.match(line)
        if not match:
            continue
        access = "RW" if re.search(r"\bRW\b", match.group("rest"), re.IGNORECASE) else "RO"
        configs.append(
            ProtocolConfig(
                protocol="snmp",
                service=f"community {len(configs) + 1} ({access})",
                settings={"version": "v2c"},
            )
        )
    return configs


# ---------------------------------------------------------------------------
# Key chains (shared by BGP TCP-AO and MACsec)
# ---------------------------------------------------------------------------


@dataclass
class KeyChain:
    name: str
    kind: str | None = None  # "tcp", "macsec", or None for a plain chain
    algorithms: list[str] = field(default_factory=list)  # one per key, as the device spells it


_KEY_CHAIN = re.compile(r"^key chain\s+(\S+)(?:\s+(\S+))?\s*$", re.IGNORECASE)
_KEY_ALGORITHM = re.compile(r"^\s+cryptographic-algorithm\s+(\S+)", re.IGNORECASE)


def parse_key_chains(output: str) -> dict[str, KeyChain]:
    """Key chains and the algorithm of each key. ``key-string`` lines are never read."""
    chains: dict[str, KeyChain] = {}
    current: KeyChain | None = None
    for line in output.splitlines():
        header = _KEY_CHAIN.match(line)
        if header:
            current = KeyChain(header.group(1), (header.group(2) or "").lower() or None)
            chains[current.name] = current
            continue
        algorithm = _KEY_ALGORITHM.match(line)
        if algorithm and current is not None:
            current.algorithms.append(algorithm.group(1).lower())
    return chains


# ---------------------------------------------------------------------------
# BGP
# ---------------------------------------------------------------------------

# How IOS-XE spells TCP-AO MAC algorithms -> the catalog's names (RFC 5926 "-96" truncation).
_TCP_AO_MAC = {
    "hmac-sha-1": "hmac-sha-1-96",
    "aes-128-cmac": "aes-128-cmac-96",
    "hmac-sha-256": "hmac-sha-256",
}
_TCP_AO_WEAKEST_FIRST = ("hmac-sha-1-96", "aes-128-cmac-96", "hmac-sha-256")


def _weakest(values: list[str], order: tuple[str, ...]) -> str | None:
    """The weakest of ``values`` by ``order`` (weakest first); an unlisted value is weakest."""
    if not values:
        return None
    return min(values, key=lambda v: order.index(v) if v in order else -1)


@dataclass
class _BgpAuth:
    method: str  # "md5" or "tcp-ao"
    key_chain: str | None = None


def parse_bgp_neighbors(
    running_config: str, key_chains: dict[str, KeyChain] | None = None
) -> list[ProtocolConfig]:
    """BGP neighbors and how their TCP sessions are authenticated.

    ``neighbor X password`` is TCP MD5 and ``neighbor X ao KEYCHAIN`` is TCP-AO; the
    two exclude each other. Settings come from the neighbor, its peer group, or
    its ``inherit peer-session`` template. A neighbor with none of these has no
    authentication. The MD5 password and the TCP-AO key string are never read.
    """
    key_chains = key_chains or {}
    direct: dict[tuple[str, str | None], _BgpAuth] = {}
    group_of: dict[tuple[str, str | None], str] = {}
    session_of: dict[tuple[str, str | None], str] = {}
    templates: dict[str, _BgpAuth] = {}
    neighbors: list[tuple[str, str | None]] = []

    vrf: str | None = None
    template: str | None = None
    template_indent = 0

    def see(address: str) -> None:
        key = (address, vrf)
        if _is_address(address) and key not in neighbors:
            neighbors.append(key)

    for line in running_config.splitlines():
        stripped = line.strip()
        if not stripped or stripped == "!":
            continue
        tokens = stripped.split()
        if template is not None and _indent(line) > template_indent:
            if tokens[0] == "password":
                templates[template] = _BgpAuth("md5")
            elif tokens[0] == "ao" and len(tokens) > 1:
                templates[template] = _BgpAuth("tcp-ao", tokens[1])
            continue
        template = None
        if tokens[:2] == ["template", "peer-session"] and len(tokens) > 2:
            template, template_indent = tokens[2], _indent(line)
            continue
        if tokens[0] == "address-family":
            vrf = tokens[tokens.index("vrf") + 1] if "vrf" in tokens[:-1] else None
            continue
        if tokens[0] == "exit-address-family":
            vrf = None
            continue
        if tokens[0] != "neighbor" or len(tokens) < 3:
            continue
        target, verb, rest = tokens[1], tokens[2], tokens[3:]
        key = (target, vrf)
        if verb == "remote-as":
            see(target)
        elif verb == "peer-group" and rest:
            see(target)
            group_of[key] = rest[0]
        elif verb == "inherit" and rest[:1] == ["peer-session"] and len(rest) > 1:
            see(target)
            session_of[key] = rest[1]
        elif verb == "password":
            see(target)
            direct[key] = _BgpAuth("md5")
        elif verb == "ao" and rest:
            see(target)
            direct[key] = _BgpAuth("tcp-ao", rest[0])

    def auth_for(address: str, in_vrf: str | None) -> _BgpAuth | None:
        key = (address, in_vrf)
        if key in direct:
            return direct[key]
        group = group_of.get(key)
        if group is not None:
            found = direct.get((group, in_vrf)) or direct.get((group, None))
            if found is not None:
                return found
        session = session_of.get(key)
        return templates.get(session) if session else None

    configs: list[ProtocolConfig] = []
    for address, in_vrf in neighbors:
        auth = auth_for(address, in_vrf)
        settings = {"auth": auth.method if auth else "none"}
        if auth and auth.method == "tcp-ao" and auth.key_chain in key_chains:
            macs = [
                _TCP_AO_MAC.get(name, _value(name))
                for name in key_chains[auth.key_chain].algorithms
            ]
            mac = _weakest(macs, _TCP_AO_WEAKEST_FIRST)
            if mac:
                settings["mac"] = mac
        suffix = f" (vrf {in_vrf})" if in_vrf else ""
        configs.append(
            ProtocolConfig(protocol="bgp", service=f"neighbor {address}{suffix}", settings=settings)
        )
    return configs


# ---------------------------------------------------------------------------
# MACsec / MKA
# ---------------------------------------------------------------------------

_MACSEC_SUITES_WEAKEST_FIRST = ("gcm-aes-128", "gcm-aes-xpn-128", "gcm-aes-256", "gcm-aes-xpn-256")
# The CAK has the length the CMAC algorithm needs (IOS-XE: 32 hex digits for 128 bits, 64 for 256).
_CAK_BITS = {"aes-128-cmac": 128, "aes-256-cmac": 256}
# Cisco's MACsec guide: the default cipher suite of an MKA policy is always GCM-AES-128.
_DEFAULT_SUITE = "gcm-aes-128"


def parse_macsec(
    output: str, key_chains: dict[str, KeyChain] | None = None
) -> tuple[list[ProtocolConfig], list[str]]:
    """MACsec interfaces: cipher suite, whether the key is pre-shared or from 802.1X, and CAK size.

    ``output`` is the interface, ``mka policy`` and ``macsec`` lines of the running
    configuration. Returns the protocol configs and notes about assumptions made.
    """
    key_chains = key_chains or {}
    notes: list[str] = []
    policies: dict[str, list[str]] = {}
    interfaces: dict[str, dict[str, str | bool]] = {}
    policy: str | None = None
    interface: str | None = None

    for line in output.splitlines():
        stripped = line.strip()
        tokens = stripped.lower().split()
        if not tokens:
            continue
        if line[:1] not in (" ", "\t"):  # a top-level line closes the current block
            policy = interface = None
            if tokens[:2] == ["mka", "policy"] and len(tokens) > 2:
                policy = stripped.split()[2]
                policies.setdefault(policy, [])
            elif tokens[0] == "interface" and len(tokens) > 1:
                interface = stripped.split(None, 1)[1]
                interfaces.setdefault(interface, {})
            continue
        if policy is not None and tokens[0] == "macsec-cipher-suite":
            policies[policy].extend(_value(token) for token in tokens[1:])
        elif interface is not None:
            entry = interfaces[interface]
            if tokens == ["macsec"] or tokens[:2] == ["macsec", "network-link"]:
                entry["macsec"] = True
            elif tokens[:2] == ["mka", "policy"] and len(tokens) > 2:
                entry["policy"] = stripped.split()[2]
            elif tokens[:2] == ["mka", "pre-shared-key"]:
                entry["psk"] = True
                if "key-chain" in tokens[:-1]:
                    entry["key_chain"] = stripped.split()[tokens.index("key-chain") + 1]

    configs: list[ProtocolConfig] = []
    for name, entry in interfaces.items():
        if not (entry.get("macsec") or entry.get("psk")):
            continue
        policy_name = entry.get("policy")
        suites = policies.get(str(policy_name), []) if policy_name else []
        if suites:
            suite = _weakest(suites, _MACSEC_SUITES_WEAKEST_FIRST) or _DEFAULT_SUITE
            if len(set(suites)) > 1:
                notes.append(
                    f"MKA policy {policy_name} offers several cipher suites; "
                    f"{name} is graded on the weakest ({suite})."
                )
        else:
            suite = _DEFAULT_SUITE
        settings = {"cipher_suite": suite, "key_source": "static" if entry.get("psk") else "eap"}
        key_bits: int | None = None
        chain = key_chains.get(str(entry.get("key_chain", "")))
        if entry.get("psk") and chain is not None:
            sizes = [_CAK_BITS[a] for a in chain.algorithms if a in _CAK_BITS]
            key_bits = min(sizes) if sizes else None
        configs.append(
            ProtocolConfig(
                protocol="macsec",
                service=f"interface {name}"[:200],
                settings=settings,
                key_bits=key_bits,
            )
        )
    return configs, notes


# ---------------------------------------------------------------------------
# RADIUS and TACACS+
# ---------------------------------------------------------------------------

_AAA_BLOCK = re.compile(r"^(radius|tacacs) server\s+(\S+)\s*$", re.IGNORECASE)
_AAA_LEGACY_HOST = re.compile(r"^(radius|tacacs)-server host\s+(\S+)(?P<rest>.*)$", re.IGNORECASE)
_AAA_LEGACY_KEY = re.compile(r"^(radius|tacacs)-server key\b", re.IGNORECASE)
_HAS_KEY = re.compile(r"(?:^|\s)key(?:\s|$)", re.IGNORECASE)


def parse_aaa_servers(output: str) -> list[ProtocolConfig]:
    """RADIUS and TACACS+ servers and how traffic to them is protected.

    RADIUS is ``udp`` unless the server block has ``tls`` or ``dtls`` settings (RadSec).
    TACACS+ with a shared key obscures the body with MD5; without one it is
    ``unencrypted``. A global ``tacacs-server key`` covers hosts with no key of their own.
    Shared secrets are never read.
    """
    servers: list[dict[str, str | bool]] = []
    global_key = {"radius": False, "tacacs": False}
    current: dict[str, str | bool] | None = None

    for line in output.splitlines():
        if line[:1] not in (" ", "\t"):
            current = None
            stripped = line.strip()
            block = _AAA_BLOCK.match(stripped)
            legacy = _AAA_LEGACY_HOST.match(stripped)
            if block:
                current = {"kind": block.group(1).lower(), "name": block.group(2), "address": ""}
                servers.append(current)
            elif legacy:
                servers.append(
                    {
                        "kind": legacy.group(1).lower(),
                        "name": legacy.group(2),
                        "address": legacy.group(2),
                        "key": bool(_HAS_KEY.search(legacy.group("rest"))),
                    }
                )
            elif _AAA_LEGACY_KEY.match(stripped):
                global_key[stripped.split("-", 1)[0].lower()] = True
            continue
        if current is None:
            continue
        tokens = line.split()
        if not tokens:
            continue
        head = tokens[0].lower()
        if head == "address" and len(tokens) >= 3:
            current["address"] = tokens[2]
        elif head == "key":
            current["key"] = True
        elif head in ("tls", "dtls"):
            current["transport"] = head

    configs: list[ProtocolConfig] = []
    for server in servers:
        kind = str(server["kind"])
        name, address = str(server["name"]), str(server.get("address") or "")
        label = f"server {name}" + (f" ({address})" if address and address != name else "")
        if kind == "radius":
            settings = {"transport": str(server.get("transport", "udp"))}
            protocol = "radius"
        else:
            protected = bool(server.get("key")) or global_key["tacacs"]
            settings = {
                "transport": str(server.get("transport", "md5" if protected else "unencrypted"))
            }
            protocol = "tacacs"
        configs.append(ProtocolConfig(protocol=protocol, service=label[:200], settings=settings))
    return configs
