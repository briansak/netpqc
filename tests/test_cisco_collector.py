"""Tests for the Cisco collector, run entirely in mock mode."""

import pytest

from netpqc.collectors import (
    BaseCollector,
    CiscoCollector,
    CollectorConnectionError,
    DeviceCredentials,
    get_collector_class,
)
from netpqc.collectors._cisco_samples import MOCK_OUTPUTS
from netpqc.collectors.cisco import (
    parse_mypubkey_rsa_bits,
    parse_secsh_rsa_bits,
    parse_show_ip_ssh,
    parse_show_version,
)

CREDS = DeviceCredentials(username="admin", password="secret")


def test_platform_info() -> None:
    with CiscoCollector("192.0.2.1", CREDS, mock=True) as c:
        info = c.get_platform_info()
    assert info.vendor == "cisco"
    assert info.hostname == "core-sw1"
    assert info.model == "C9300-48P"
    assert info.os_name == "IOS-XE"
    assert info.os_version == "17.03.04"
    assert info.serial_number == "FCW2146L0AB"
    assert info.system_image == "flash:packages.conf"


def test_crypto_config_ssh() -> None:
    with CiscoCollector("192.0.2.1", CREDS, mock=True) as c:
        crypto = c.get_crypto_config()
    assert crypto.ssh is not None
    assert crypto.ssh.enabled is True
    assert crypto.ssh.protocol_version == "2.0"
    assert crypto.ssh.kex_algorithms == ["diffie-hellman-group14-sha1"]
    assert crypto.ssh.min_dh_key_size == 2048
    assert "aes256-ctr" in crypto.ssh.encryption_algorithms


def test_boot_integrity() -> None:
    with CiscoCollector("192.0.2.1", CREDS, mock=True) as c:
        boot = c.get_boot_integrity()
    assert boot.image_signed is True
    assert boot.signature_algorithm == "2048-bit RSA"
    assert boot.hash_algorithm == "SHA512"
    # Secure Boot is not collected, so it must be unknown rather than False.
    assert boot.secure_boot_enabled is None


def test_ssh_disabled_old_ios_reports_note() -> None:
    config, _ = parse_show_ip_ssh("SSH Disabled - version 1.99\n")
    assert config.enabled is False

    config, notes = parse_show_ip_ssh("SSH Enabled - version 1.99\n")
    assert config.enabled is True
    assert any("KEX" in n for n in notes)


def test_old_ios_version_parsing() -> None:
    out = "Cisco IOS Software, C2960 Software, Version 15.2(4)E10, RELEASE SOFTWARE (fc2)\n"
    info = parse_show_version(out)
    assert info.os_name == "IOS"
    assert info.os_version == "15.2(4)E10"


def test_commands_require_connect() -> None:
    collector = CiscoCollector("192.0.2.1", CREDS, mock=True)
    with pytest.raises(CollectorConnectionError):
        collector.get_platform_info()


def test_registry_and_abc_enforcement() -> None:
    assert get_collector_class("Cisco") is CiscoCollector

    with pytest.raises(TypeError):
        BaseCollector("192.0.2.1", CREDS)  # type: ignore[abstract]

    # A subclass that forgets an abstract method cannot be instantiated.
    class Incomplete(BaseCollector):
        def connect(self) -> None: ...

    with pytest.raises(TypeError):
        Incomplete("192.0.2.1", CREDS)  # type: ignore[abstract]


# -- RSA host key size ---------------------------------------------------------


def _der(tag: int, value: bytes) -> bytes:
    length = len(value)
    if length < 0x80:
        return bytes([tag, length]) + value
    size = (length.bit_length() + 7) // 8
    return bytes([tag, 0x80 | size]) + length.to_bytes(size, "big") + value


def _rsa_spki_hex(bits: int) -> str:
    modulus = (1 << (bits - 1)) | 1
    pkcs1 = _der(
        0x30, _der(0x02, b"\x00" + modulus.to_bytes(bits // 8, "big")) + _der(0x02, b"\x01\x00\x01")
    )
    alg = bytes.fromhex("300D06092A864886F70D0101010500")
    return _der(0x30, alg + _der(0x03, b"\x00" + pkcs1)).hex().upper()


def _key_block(name: str, hex_data: str) -> str:
    groups = [hex_data[i : i + 8] for i in range(0, len(hex_data), 8)]
    lines = ["  " + " ".join(groups[i : i + 8]) for i in range(0, len(groups), 8)]
    return (
        "% Key pair was generated at: 10:15:32 UTC Mar 1 2024\n"
        f"Key name: {name}\nKey type: RSA KEYS\n Usage: General Purpose Key\n Key Data:\n"
        + "\n".join(lines)
        + "\n"
    )


def test_mock_collects_host_key_bits() -> None:
    with CiscoCollector("192.0.2.1", CREDS, mock=True) as c:
        crypto = c.get_crypto_config()
    assert crypto.ssh is not None and crypto.ssh.host_key_bits == 2048
    # "% Key pair was generated" must not be mistaken for a command error.
    assert not any("not supported" in n for n in crypto.notes)


def test_host_key_falls_back_to_show_ip_ssh(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(MOCK_OUTPUTS, "show crypto key mypubkey rsa")
    with CiscoCollector("192.0.2.1", CREDS, mock=True) as c:
        crypto = c.get_crypto_config()
    assert crypto.ssh is not None and crypto.ssh.host_key_bits == 2048
    assert any("mypubkey rsa' is not supported" in n for n in crypto.notes)


def test_host_key_unknown_when_no_source(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(MOCK_OUTPUTS, "show crypto key mypubkey rsa")
    no_blob = "\n".join(
        line for line in MOCK_OUTPUTS["show ip ssh"].splitlines() if not line.startswith("ssh-rsa")
    )
    monkeypatch.setitem(MOCK_OUTPUTS, "show ip ssh", no_blob)
    with CiscoCollector("192.0.2.1", CREDS, mock=True) as c:
        crypto = c.get_crypto_config()
    assert crypto.ssh is not None and crypto.ssh.host_key_bits is None
    assert any("could not be determined" in n for n in crypto.notes)


def test_mypubkey_picks_ssh_key_by_name() -> None:
    output = _key_block("other", _rsa_spki_hex(1024)) + _key_block("ssh-key", _rsa_spki_hex(3072))
    assert parse_mypubkey_rsa_bits(output, "ssh-key") == 3072
    # Without a name: first key that is not a ".server" key.
    server_first = _key_block("x.server", _rsa_spki_hex(1024)) + _key_block(
        "x", _rsa_spki_hex(4096)
    )
    assert parse_mypubkey_rsa_bits(server_first) == 4096


def test_mypubkey_bad_data_is_none() -> None:
    assert parse_mypubkey_rsa_bits(_key_block("k", "DEADBEEF")) is None
    assert parse_mypubkey_rsa_bits("") is None
    assert parse_secsh_rsa_bits("ssh-rsa not*base64") is None
