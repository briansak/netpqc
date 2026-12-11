"""Config-only protocols read from a Cisco device: parsers, secrecy, and the report."""

from __future__ import annotations

import pytest

from netpqc.collectors import _cisco_samples as samples
from netpqc.collectors.base import DeviceCredentials
from netpqc.collectors.cisco import CiscoCollector
from netpqc.collectors.cisco_protocols import (
    parse_aaa_servers,
    parse_bgp_neighbors,
    parse_key_chains,
    parse_macsec,
    parse_snmp_communities,
    parse_snmp_users,
)
from netpqc.core.allowlist import CommandNotAllowedError, ensure_read_only
from netpqc.evaluators.cnsa2 import CnsaTier, evaluate_matrix
from netpqc.evaluators.collector_adapter import collect_host_snapshot
from netpqc.standards.catalog import load_catalog


def by_service(configs):
    return {c.service: c for c in configs}


def collector() -> CiscoCollector:
    creds = DeviceCredentials(username="u", password="p")
    return CiscoCollector("192.0.2.9", creds, mock=True)


# -- SNMP ---------------------------------------------------------------------


def test_snmp_users_are_normalized_to_the_catalog_vocabulary() -> None:
    configs = by_service(parse_snmp_users(samples.SHOW_SNMP_USER, samples.SHOW_SNMP_GROUP))
    assert configs["user monitor"].settings == {
        "version": "v3",
        "level": "priv",
        "auth": "sha1",
        "priv": "aes128",
    }
    assert configs["user legacy-ro"].settings["auth"] == "md5"
    assert configs["user legacy-ro"].settings["priv"] == "des"


def test_a_group_that_accepts_noauth_wins_over_the_users_algorithms() -> None:
    user = (
        "User name: bob\nAuthentication Protocol: SHA256\nPrivacy Protocol: AES256\nGroup-name: g\n"
    )
    group = "groupname: g    security model:v3 noauth\nreadview : v\n"
    (config,) = parse_snmp_users(user, group)
    assert config.settings["level"] == "noauth"
    assert config.settings["auth"] == "sha256"


def test_a_user_without_protocols_is_noauth() -> None:
    user = "User name: bob\nAuthentication Protocol: None\nPrivacy Protocol: None\n"
    (config,) = parse_snmp_users(user)
    assert config.settings == {"version": "v3", "level": "noauth"}


def test_v1_and_v2c_group_names_are_ignored() -> None:
    # On IOS a v1/v2c group can be named after the community string.
    group = "groupname: secret-community    security model:v1\n"
    user = "User name: bob\nAuthentication Protocol: SHA\nPrivacy Protocol: AES128\nGroup-name: g\n"
    (config,) = parse_snmp_users(user, group)
    assert "secret-community" not in repr(config)
    assert config.settings["level"] == "priv"


def test_communities_are_counted_and_the_string_is_dropped() -> None:
    configs = parse_snmp_communities(samples.SNMP_COMMUNITIES)
    assert [c.service for c in configs] == ["community 1 (RO)", "community 2 (RW)"]
    assert all(c.settings == {"version": "v2c"} for c in configs)
    assert "mock-community" not in repr(configs)


# -- Key chains and BGP -------------------------------------------------------


def test_key_chains_keep_algorithms_but_not_key_strings() -> None:
    chains = parse_key_chains(samples.RUNNING_KEY_CHAINS)
    assert chains["BGP-AO"].kind == "tcp"
    assert chains["BGP-AO"].algorithms == ["hmac-sha-256"]
    assert chains["MKA-KEYS"].kind == "macsec"
    assert "0822455D0A16" not in repr(chains)


def test_bgp_neighbors_are_graded_on_md5_ao_or_nothing() -> None:
    chains = parse_key_chains(samples.RUNNING_KEY_CHAINS)
    configs = by_service(parse_bgp_neighbors(samples.RUNNING_BGP, chains))
    assert configs["neighbor 192.0.2.1"].settings == {"auth": "md5"}
    assert configs["neighbor 192.0.2.2"].settings == {"auth": "tcp-ao", "mac": "hmac-sha-256"}
    assert configs["neighbor 192.0.2.3"].settings == {"auth": "none"}
    assert "0822455D0A16" not in repr(configs)


BGP_INHERITANCE = """\
router bgp 65000
 neighbor PEERS peer-group
 neighbor PEERS ao KC
 neighbor 198.51.100.1 remote-as 65001
 neighbor 198.51.100.1 peer-group PEERS
 template peer-session SESS
  password 7 0822455D0A16
 exit-peer-session
 neighbor 198.51.100.2 remote-as 65002
 neighbor 198.51.100.2 inherit peer-session SESS
 address-family ipv4 vrf RED
  neighbor 203.0.113.1 remote-as 65010
  neighbor 203.0.113.1 password 7 0822455D0A16
 exit-address-family
 neighbor 2001:db8::1 remote-as 65020
"""


def test_bgp_settings_are_inherited_from_peer_groups_and_session_templates() -> None:
    chains = parse_key_chains("key chain KC tcp\n key 1\n  cryptographic-algorithm hmac-sha-1\n")
    configs = by_service(parse_bgp_neighbors(BGP_INHERITANCE, chains))
    assert configs["neighbor 198.51.100.1"].settings == {"auth": "tcp-ao", "mac": "hmac-sha-1-96"}
    assert configs["neighbor 198.51.100.2"].settings == {"auth": "md5"}
    assert configs["neighbor 203.0.113.1 (vrf RED)"].settings == {"auth": "md5"}
    assert configs["neighbor 2001:db8::1"].settings == {"auth": "none"}
    assert "neighbor PEERS" not in configs  # a peer group is not a neighbor


def test_the_weakest_key_in_a_tcp_ao_chain_is_graded() -> None:
    text = (
        "key chain KC tcp\n key 1\n  cryptographic-algorithm hmac-sha-256\n"
        " key 2\n  cryptographic-algorithm aes-128-cmac\n"
    )
    config = parse_bgp_neighbors(
        "router bgp 1\n neighbor 192.0.2.1 remote-as 2\n neighbor 192.0.2.1 ao KC\n",
        parse_key_chains(text),
    )[0]
    assert config.settings["mac"] == "aes-128-cmac-96"


def test_no_bgp_output_means_no_neighbors() -> None:
    assert parse_bgp_neighbors("") == []


# -- MACsec -------------------------------------------------------------------


def test_macsec_reads_cipher_key_source_and_cak_length() -> None:
    chains = parse_key_chains(samples.RUNNING_KEY_CHAINS)
    configs, notes = parse_macsec(samples.RUNNING_MACSEC, chains)
    by = by_service(configs)
    assert set(by) == {"interface TenGigabitEthernet1/1/1", "interface GigabitEthernet1/0/2"}
    psk = by["interface TenGigabitEthernet1/1/1"]
    assert psk.settings == {"cipher_suite": "gcm-aes-256", "key_source": "static"}
    assert psk.key_bits == 256
    eap = by["interface GigabitEthernet1/0/2"]
    # No policy named: the documented default suite, and the key comes from 802.1X.
    assert eap.settings == {"cipher_suite": "gcm-aes-128", "key_source": "eap"}
    assert eap.key_bits is None
    assert notes == []


def test_a_policy_offering_both_suites_is_graded_on_the_weaker() -> None:
    text = (
        "mka policy P\n macsec-cipher-suite gcm-aes-256 gcm-aes-128\n"
        "interface Te1/1/1\n macsec network-link\n mka policy P\n"
        " mka pre-shared-key key-chain K\n"
    )
    configs, notes = parse_macsec(text, parse_key_chains("key chain K macsec\n key 1\n"))
    assert configs[0].settings["cipher_suite"] == "gcm-aes-128"
    assert configs[0].key_bits is None  # chain has no algorithm line
    assert any("weakest" in n for n in notes)


# -- RADIUS and TACACS+ -------------------------------------------------------


def test_aaa_servers_report_transport_not_secrets() -> None:
    configs = by_service(parse_aaa_servers(samples.RUNNING_AAA))
    assert configs["server ISE-1 (10.0.0.5)"].settings == {"transport": "udp"}
    assert configs["server ISE-TLS (10.0.0.6)"].settings == {"transport": "tls"}
    assert configs["server TAC-1 (10.0.0.7)"].settings == {"transport": "md5"}
    assert "094F471A1A0A" not in repr(configs)


def test_tacacs_without_any_key_is_unencrypted() -> None:
    text = "tacacs server T\n address ipv4 10.0.0.1\n single-connection\n"
    (config,) = parse_aaa_servers(text)
    assert config.protocol == "tacacs"
    assert config.settings == {"transport": "unencrypted"}


def test_a_global_tacacs_key_covers_hosts_without_their_own() -> None:
    text = "tacacs-server host 10.0.0.1\ntacacs-server key 7 0822455D0A16\n"
    (config,) = parse_aaa_servers(text)
    assert config.settings == {"transport": "md5"}


def test_legacy_radius_hosts_are_udp() -> None:
    (config,) = parse_aaa_servers("radius-server host 10.0.0.2 key 7 0822455D0A16\n")
    assert config.protocol == "radius"
    assert config.settings == {"transport": "udp"}


# -- Collector, allowlist, report ---------------------------------------------


def test_the_commands_are_allowlisted_and_nothing_else_is() -> None:
    for command in samples.MOCK_OUTPUTS:
        ensure_read_only(command)
    with pytest.raises(CommandNotAllowedError):
        ensure_read_only("show running-config")
    with pytest.raises(CommandNotAllowedError):
        ensure_read_only("show running-config | section ^router bgp | include password")


def test_the_mock_collector_returns_every_protocol() -> None:
    with collector() as c:
        result = c.get_protocol_configs()
    assert {cfg.protocol for cfg in result.configs} == {
        "snmp",
        "bgp",
        "macsec",
        "radius",
        "tacacs",
    }
    assert result.notes == []


def test_nothing_secret_survives_collection() -> None:
    with collector() as c:
        result = c.get_protocol_configs()
    text = result.model_dump_json()
    for secret in ("0822455D0A16", "094F471A1A0A", "mock-community"):
        assert secret not in text


def test_an_unsupported_command_is_noted_and_the_rest_still_collected(monkeypatch) -> None:
    broken = dict(samples.MOCK_OUTPUTS)
    del broken["show running-config | section ^router bgp"]
    monkeypatch.setattr("netpqc.collectors.cisco.MOCK_OUTPUTS", broken)
    with collector() as c:
        result = c.get_protocol_configs()
    assert any("router bgp" in n for n in result.notes)
    assert "bgp" not in {cfg.protocol for cfg in result.configs}
    assert "snmp" in {cfg.protocol for cfg in result.configs}


def test_the_snapshot_carries_protocols_and_the_matrix_grades_them() -> None:
    with collector() as c:
        snapshot = collect_host_snapshot(c)
    assert snapshot.protocol_configs
    assert {p.source for p in snapshot.protocol_configs} == {"ssh_cli"}
    matrix = evaluate_matrix(snapshot, catalog=load_catalog()).matrix
    # MD5-authenticated BGP, DES SNMP and AES-128 MACsec on a host cannot be compliant.
    assert matrix.protocols is not None
    assert matrix.protocols.tier is not CnsaTier.COMPLIANT
