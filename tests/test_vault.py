"""Credential providers, redaction, and the read-only command allowlist."""

import logging

import pytest
from keyring.errors import KeyringError

from netpqc.collectors import CiscoCollector, DeviceCredentials
from netpqc.collectors._cisco_samples import MOCK_OUTPUTS
from netpqc.core.vault import (
    READ_ONLY_COMMANDS,
    ChainCredentialProvider,
    CommandNotAllowedError,
    EnvCredentialProvider,
    KeyringCredentialProvider,
    build_credential_provider,
    ensure_read_only,
    redact,
)

ENV = {
    "NETPQC_DEVICE_USERNAME": "netops",
    "NETPQC_DEVICE_PASSWORD": "default-secret",
    "NETPQC_DEVICE_CISCO_USERNAME": "cisco-ops",
    "NETPQC_DEVICE_CISCO_PASSWORD": "cisco-secret",
    "NETPQC_DEVICE_CISCO_ENABLE_SECRET": "enable-secret",
}


# -- allowlist -----------------------------------------------------------------


@pytest.mark.parametrize(
    "command", ["show version", "  SHOW   ip  ssh ", "show cdp neighbors detail"]
)
def test_allowlisted_commands_pass(command: str) -> None:
    assert ensure_read_only(command) == command


@pytest.mark.parametrize(
    "command",
    [
        "configure terminal",
        "reload",
        "show version | redirect flash:x",
        "show version\nconfigure terminal",
        "show running-config",
        "",
    ],
)
def test_other_commands_are_rejected(command: str) -> None:
    with pytest.raises(CommandNotAllowedError):
        ensure_read_only(command)


def test_cisco_collector_enforces_allowlist_even_in_mock_mode() -> None:
    creds = DeviceCredentials(username="u", password="p")
    with CiscoCollector("192.0.2.1", creds, mock=True) as collector:
        with pytest.raises(CommandNotAllowedError):
            collector._run("configure terminal")
    # Every command the collector sends (as captured in mock data) is allowlisted.
    assert set(MOCK_OUTPUTS) <= READ_ONLY_COMMANDS


# -- env provider --------------------------------------------------------------


def test_env_provider_vendor_override_and_default() -> None:
    provider = EnvCredentialProvider(ENV)
    cisco = provider.get("192.0.2.1", "cisco")
    assert cisco is not None and cisco.username == "cisco-ops"
    assert cisco.enable_secret is not None
    assert cisco.enable_secret.get_secret_value() == "enable-secret"

    other = provider.get("192.0.2.1", "juniper")
    assert other is not None and other.username == "netops"
    assert other.enable_secret is None
    assert provider.available()


def test_env_provider_needs_username_and_password() -> None:
    provider = EnvCredentialProvider({"NETPQC_DEVICE_USERNAME": "netops"})
    assert provider.get("192.0.2.1", None) is None
    assert not provider.available()
    # A vendor password without its username does not count.
    assert not EnvCredentialProvider({"NETPQC_DEVICE_CISCO_PASSWORD": "x"}).available()


def test_secrets_never_appear_in_repr_or_json() -> None:
    creds = EnvCredentialProvider(ENV).get("192.0.2.1", "cisco")
    assert creds is not None
    for text in (repr(creds), str(creds), creds.model_dump_json()):
        assert "cisco-secret" not in text and "enable-secret" not in text


# -- keyring provider ----------------------------------------------------------


def _fake_keyring(entries: dict[str, str]) -> KeyringCredentialProvider:
    def get_password(service: str, key: str) -> str | None:
        assert service == "netpqc"
        return entries.get(key)

    return KeyringCredentialProvider(get_password=get_password)


def test_keyring_scope_order_host_vendor_default() -> None:
    provider = _fake_keyring(
        {
            "192.0.2.1:username": "host-user",
            "192.0.2.1:password": "host-pass",
            "cisco:username": "vendor-user",
            "cisco:password": "vendor-pass",
            "default:username": "default-user",
            "default:password": "default-pass",
        }
    )
    assert getattr(provider.get("192.0.2.1", "cisco"), "username", None) == "host-user"
    assert getattr(provider.get("192.0.2.2", "cisco"), "username", None) == "vendor-user"
    assert getattr(provider.get("192.0.2.2", None), "username", None) == "default-user"
    assert provider.available()


def test_keyring_errors_mean_no_credentials_and_leak_nothing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def broken(service: str, key: str) -> str | None:
        raise KeyringError("backend locked")

    provider = KeyringCredentialProvider(get_password=broken)
    with caplog.at_level(logging.WARNING):
        assert provider.get("192.0.2.1", "cisco") is None
        assert not provider.available()
    assert "backend locked" in caplog.text


# -- chain, factory, redaction ---------------------------------------------------


def test_chain_first_provider_with_credentials_wins() -> None:
    empty = EnvCredentialProvider({})
    keyring_provider = _fake_keyring({"default:username": "k", "default:password": "kp"})
    chain = ChainCredentialProvider([empty, keyring_provider, EnvCredentialProvider(ENV)])
    assert getattr(chain.get("192.0.2.1", None), "username", None) == "k"
    assert chain.available()
    assert not ChainCredentialProvider([empty]).available()


def test_build_credential_provider() -> None:
    chain = build_credential_provider(environ={})
    assert [p.name for p in chain.providers] == ["env", "keyring"]
    env_only = build_credential_provider("env", environ=ENV)
    assert [p.name for p in env_only.providers] == ["env"]
    assert env_only.available()
    with pytest.raises(ValueError, match="not implemented"):
        build_credential_provider("env,vault")
    with pytest.raises(ValueError, match="Unknown credential provider"):
        build_credential_provider("ldap")


def test_redact_removes_password_and_enable_secret() -> None:
    creds = EnvCredentialProvider(ENV).get("192.0.2.1", "cisco")
    text = "auth failed for cisco-ops with cisco-secret then enable-secret"
    assert redact(text, creds) == "auth failed for cisco-ops with *** then ***"
    assert redact(text, None) == text
