"""Device logins: password or SSH key (PKI), per scan, held in memory only."""

from __future__ import annotations

import datetime
from pathlib import Path
from typing import Any

import paramiko
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.serialization import ssh as crypto_ssh
from fastapi.testclient import TestClient
from pydantic import ValidationError

import netpqc.api.main as api_main
from netpqc.collectors import CiscoCollector, CollectorConnectionError, DeviceCredentials
from netpqc.collectors.sshkeys import PrivateKeyError, load_private_key
from netpqc.core.vault import (
    EnvCredentialProvider,
    FixedCredentialProvider,
    redact,
)
from netpqc.discovery.model_driven import RestconfCollector, _paramiko_channel

PASSPHRASE = "correct horse battery"


def _openssh(key: Any, passphrase: str | None = None) -> str:
    encryption: Any = (
        serialization.BestAvailableEncryption(passphrase.encode())
        if passphrase
        else serialization.NoEncryption()
    )
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, encryption
    ).decode()


ED25519 = ed25519.Ed25519PrivateKey.generate()
KEY = _openssh(ED25519)
ENCRYPTED_KEY = _openssh(ED25519, PASSPHRASE)
RSA_PEM = (
    rsa.generate_private_key(65537, 2048)
    .private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    .decode()
)


def _certificate(key: ed25519.Ed25519PrivateKey = ED25519) -> str:
    ca = ed25519.Ed25519PrivateKey.generate()
    now = int(datetime.datetime.now(datetime.UTC).timestamp())
    cert = (
        crypto_ssh.SSHCertificateBuilder()
        .public_key(key.public_key())
        .type(crypto_ssh.SSHCertificateType.USER)
        .valid_principals([b"netpqc"])
        .valid_after(now - 60)
        .valid_before(now + 3600)
        .sign(ca)
    )
    return cert.public_bytes().decode()


def _login(**fields: Any) -> dict[str, Any]:
    return {"username": "netpqc", "method": "key", "private_key": KEY, **fields}


# -- credentials and key loading ------------------------------------------------------


def test_credentials_need_a_password_or_a_key() -> None:
    with pytest.raises(ValidationError):
        DeviceCredentials(username="u")
    with pytest.raises(ValidationError):
        DeviceCredentials(username="u", certificate=_certificate())  # no key
    assert DeviceCredentials(username="u", password="p").has_password
    assert not DeviceCredentials(username="u", private_key=KEY).has_password


@pytest.mark.parametrize("pem", [KEY, RSA_PEM])
def test_loads_openssh_and_pem_keys(pem: str) -> None:
    key = load_private_key(DeviceCredentials(username="u", private_key=pem))
    assert isinstance(key, paramiko.PKey)


def test_encrypted_key_needs_the_right_passphrase() -> None:
    def creds(passphrase: str | None) -> DeviceCredentials:
        return DeviceCredentials(username="u", private_key=ENCRYPTED_KEY, key_passphrase=passphrase)

    assert load_private_key(creds(PASSPHRASE)) is not None
    with pytest.raises(PrivateKeyError, match="passphrase"):
        load_private_key(creds(None))
    with pytest.raises(PrivateKeyError, match="wrong passphrase") as wrong:
        load_private_key(creds("nope"))
    assert "nope" not in str(wrong.value) and ENCRYPTED_KEY not in str(wrong.value)


@pytest.mark.parametrize(
    "text", ["hello", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"]
)
def test_rejects_things_that_are_not_keys(text: str) -> None:
    with pytest.raises(PrivateKeyError) as error:
        load_private_key(DeviceCredentials(username="u", private_key=text))
    assert text not in str(error.value)


def test_certificate_is_attached_and_checked() -> None:
    cert = _certificate()
    key = load_private_key(DeviceCredentials(username="u", private_key=KEY, certificate=cert))
    assert key is not None and key.public_blob is not None
    assert key.public_blob.key_type.endswith("-cert-v01@openssh.com")
    public = (
        ED25519.public_key()
        .public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        .decode()
    )
    for bad in ("garbage", public):
        with pytest.raises(PrivateKeyError, match="certificate"):
            load_private_key(DeviceCredentials(username="u", private_key=KEY, certificate=bad))


def test_redact_covers_the_passphrase_but_never_empty_strings() -> None:
    creds = DeviceCredentials(username="u", private_key=KEY, key_passphrase="pp-secret-1")
    assert redact("failed with pp-secret-1", creds) == "failed with ***"
    assert redact("plain text", creds) == "plain text"  # an empty password must not match


# -- providers ------------------------------------------------------------------------


def test_fixed_provider_serves_every_host_but_no_scoped_plane() -> None:
    creds = DeviceCredentials(username="u", private_key=KEY)
    provider = FixedCredentialProvider(creds)
    assert provider.available()
    assert provider.get("192.0.2.1", "cisco") is creds
    assert provider.get_scoped("192.0.2.1", "redfish") is None


def test_env_provider_reads_a_key_file(tmp_path: Path) -> None:
    key_file, cert_file = tmp_path / "id_ed25519", tmp_path / "id_ed25519-cert.pub"
    key_file.write_text(KEY)
    cert_file.write_text(_certificate())
    env = {
        "NETPQC_DEVICE_USERNAME": "svc",
        "NETPQC_DEVICE_PRIVATE_KEY_FILE": str(key_file),
        "NETPQC_DEVICE_CERTIFICATE_FILE": str(cert_file),
        "NETPQC_DEVICE_KEY_PASSPHRASE": "pp",
    }
    provider = EnvCredentialProvider(env)
    assert provider.available()  # a key alone is a login
    creds = provider.get("192.0.2.1", None)
    assert creds is not None and not creds.has_password
    assert creds.private_key is not None and creds.private_key.get_secret_value() == KEY
    assert creds.certificate is not None
    missing = EnvCredentialProvider({**env, "NETPQC_DEVICE_PRIVATE_KEY_FILE": "/no/such/key"})
    assert missing.get("192.0.2.1", None) is None and not missing.available()


# -- collectors -----------------------------------------------------------------------


def test_cisco_connects_with_only_the_supplied_key(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def handler(**params: Any) -> None:
        seen.update(params)
        raise OSError("stop here")

    monkeypatch.setattr("netpqc.collectors.cisco.ConnectHandler", handler)
    creds = DeviceCredentials(username="u", private_key=KEY)
    with pytest.raises(CollectorConnectionError):
        CiscoCollector("192.0.2.1", creds).connect()
    assert isinstance(seen["pkey"], paramiko.PKey)
    assert "password" not in seen
    assert seen["use_keys"] is False and seen["allow_agent"] is False

    seen.clear()
    both = DeviceCredentials(username="u", password="pw", private_key=KEY)
    with pytest.raises(CollectorConnectionError):
        CiscoCollector("192.0.2.1", both).connect()
    # One authentication method per attempt: with a key, the password is not also offered,
    # because a second try is a second failure on a device that counts them.
    assert "password" not in seen and "pkey" in seen

    seen.clear()
    with pytest.raises(CollectorConnectionError):
        CiscoCollector("192.0.2.1", DeviceCredentials(username="u", password="pw")).connect()
    assert "pkey" not in seen


def test_netconf_uses_the_key(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    class FakeClient:
        def set_missing_host_key_policy(self, policy: object) -> None: ...

        def connect(self, address: str, **kwargs: Any) -> None:
            seen.update(kwargs)

        def get_transport(self) -> None:
            return None

        def close(self) -> None: ...

    monkeypatch.setattr(paramiko, "SSHClient", FakeClient)
    with pytest.raises(CollectorConnectionError):
        _paramiko_channel("192.0.2.1", 830, DeviceCredentials(username="u", private_key=KEY), 5)
    assert isinstance(seen["pkey"], paramiko.PKey) and seen["password"] is None
    assert seen["look_for_keys"] is False and seen["allow_agent"] is False


def test_restconf_needs_a_password() -> None:
    collector = RestconfCollector(http_get=lambda *args, **kwargs: (200, b"{}"))  # type: ignore[arg-type,return-value]
    with pytest.raises(CollectorConnectionError, match="password"):
        collector.collect("192.0.2.1", DeviceCredentials(username="u", private_key=KEY))


# -- API ------------------------------------------------------------------------------


@pytest.fixture()
def launched(monkeypatch: pytest.MonkeyPatch) -> list[DeviceCredentials | None]:
    calls: list[DeviceCredentials | None] = []

    def fake_run_scan(scan_id: int, **kwargs: Any) -> None:
        calls.append(kwargs.get("credentials"))

    monkeypatch.setattr(api_main, "run_scan", fake_run_scan)
    return calls


def _post(client: TestClient, **extra: Any) -> Any:
    return client.post(
        "/scan", json={"targets": ["192.0.2.1"], "discovery_methods": ["ssh"], **extra}
    )


def test_scan_without_login_uses_the_server_credentials(
    client: TestClient, launched: list[DeviceCredentials | None]
) -> None:
    assert _post(client).status_code == 202
    assert launched == [None]


def test_scan_with_a_key_login_passes_it_to_the_runner_only(
    client: TestClient, launched: list[DeviceCredentials | None]
) -> None:
    response = _post(
        client,
        login=_login(passphrase="unused-but-allowed", certificate=_certificate()),
    )
    assert response.status_code == 202, response.text
    (creds,) = launched
    assert creds is not None and creds.username == "netpqc" and not creds.has_password
    assert creds.private_key is not None and creds.private_key.get_secret_value() == KEY
    assert creds.certificate is not None
    scan_id = response.json()["scan_id"]
    # Nothing about the login is stored or returned.
    for path in (f"/scans/{scan_id}", "/scans", f"/scans/{scan_id}/report?format=json"):
        body = client.get(path).text
        assert "PRIVATE KEY" not in body and "unused-but-allowed" not in body, path
    assert "login" not in response.text


def test_scan_with_a_password_login(
    client: TestClient, launched: list[DeviceCredentials | None]
) -> None:
    body = {"username": " admin ", "method": "password", "password": "hunter2"}
    assert _post(client, login=body).status_code == 202
    (creds,) = launched
    assert creds is not None and creds.username == "admin"
    assert creds.password.get_secret_value() == "hunter2" and creds.private_key is None


@pytest.mark.parametrize(
    ("login", "message"),
    [
        ({"username": "u", "method": "password"}, "needs a password"),
        (
            {"username": "u", "method": "password", "password": "p", "private_key": KEY},
            "takes no key",
        ),
        ({"username": "u", "method": "key"}, "needs a private key"),
        (
            {"username": "u", "method": "key", "private_key": KEY, "password": "p"},
            "takes no password",
        ),
        ({"username": "u", "method": "key", "private_key": "not a key"}, "PEM or OpenSSH"),
        ({"username": "u", "method": "key", "private_key": ENCRYPTED_KEY}, "passphrase"),
        (
            {"username": "u", "method": "key", "private_key": KEY, "certificate": "junk"},
            "certificate",
        ),
        ({"username": "", "method": "key", "private_key": KEY}, "String should have at least"),
        ({"username": "u", "method": "token", "password": "p"}, "password"),
    ],
)
def test_invalid_logins_are_rejected_without_echoing_secrets(
    client: TestClient,
    launched: list[DeviceCredentials | None],
    login: dict[str, str],
    message: str,
) -> None:
    response = _post(client, login=login)
    assert response.status_code == 422
    assert message in response.text
    assert launched == []
    for secret in (KEY, ENCRYPTED_KEY, "hunter2", "not a key", "junk"):
        assert secret not in response.text
    assert '"input"' not in response.text.split("login", 1)[-1]


def test_unknown_login_fields_are_rejected(client: TestClient) -> None:
    assert _post(client, login=_login(enable="x")).status_code == 422


def test_run_scan_uses_the_login_instead_of_server_credentials(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from netpqc import runner
    from netpqc.db.session import new_session
    from netpqc.rules import RulesLoader

    seen: dict[str, Any] = {}

    def select(**kwargs: Any) -> runner.MockSnapshotSource:
        seen.update(kwargs)
        return runner.MockSnapshotSource()

    monkeypatch.setattr(runner, "select_snapshot_source", select)
    scan_id = client.post("/scan", json={"targets": ["192.0.2.1"]}).json()["scan_id"]
    creds = DeviceCredentials(username="u", private_key=KEY)
    runner.run_scan(
        scan_id, session_factory=new_session, registry=RulesLoader().load_all(), credentials=creds
    )
    provider = seen["credentials"]
    assert isinstance(provider, FixedCredentialProvider)
    assert provider.get("192.0.2.1", None) is creds
