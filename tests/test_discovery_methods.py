"""Orchestrator discovery plans: merging methods, provenance, partial failures."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

import pytest

from netpqc.collectors import BaseCollector, CiscoCollector, DeviceCredentials
from netpqc.collectors.base import PlatformInfo, SSHConfig, TLSEndpoint
from netpqc.core.observations import CertificateInfo, CtAudit, SshProbeResult, TlsProbeResult
from netpqc.core.vault import EnvCredentialProvider
from netpqc.db.models import CnsaTier
from netpqc.discovery import (
    Detection,
    DiscoveryOrchestrator,
    DiscoverySettings,
    HostCollectionError,
    VendorDetector,
)
from netpqc.discovery.lldp import LLDP_REM_MAN_ADDR_OID, LLDP_REM_TABLE_OID
from netpqc.discovery.methods import HostTarget, normalize_methods
from netpqc.discovery.model_driven import ModelDrivenResult
from netpqc.evaluators.cnsa2 import evaluate_matrix
from netpqc.runner import MockSnapshotSource, select_snapshot_source

PASSWORD = "s3cret-pass"
PROVIDER = EnvCredentialProvider(
    {"NETPQC_DEVICE_USERNAME": "netops", "NETPQC_DEVICE_PASSWORD": PASSWORD}
)
NO_CREDS = EnvCredentialProvider({})


def mock_factory(
    address: str, creds: DeviceCredentials, vendor: str, settings: DiscoverySettings
) -> BaseCollector:
    return CiscoCollector(address, creds, mock=True)


class FakeSshProbe:
    def __init__(self, banner: str | None = "SSH-2.0-Cisco-1.25") -> None:
        self.banner = banner

    def probe(self, address: str, port: int = 22) -> SshProbeResult:
        if self.banner is None:
            return SshProbeResult(notes=["No SSH server answered: ConnectionRefusedError"])
        return SshProbeResult(
            banner=self.banner,
            kex_algorithms=["mlkem768x25519-sha256", "ecdh-sha2-nistp384"],
            host_key_algorithms=["ecdsa-sha2-nistp384"],
        )


class FakeTlsProbe:
    def __init__(self, groups: list[str] | None = None) -> None:
        self.groups = groups
        self.calls: list[tuple[str, tuple[int, ...], str | None]] = []

    def probe_ports(
        self, address: str, ports: Sequence[int], server_name: str | None = None
    ) -> list[TlsProbeResult]:
        self.calls.append((address, tuple(ports), server_name))
        if self.groups is None:
            return []
        return [TlsProbeResult(port=443, versions=["TLSv1.3"], groups=self.groups)]


class FakeModelDriven:
    def __init__(self, result: ModelDrivenResult | Exception) -> None:
        self.result = result
        self.seen: list[tuple[str, str]] = []

    def collect(
        self, address: str, credentials: DeviceCredentials, vendor: str | None = None
    ) -> ModelDrivenResult:
        self.seen.append((address, credentials.username))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class FakeSnmp:
    def __init__(self, rows: Mapping[str, Mapping[str, bytes | str]]) -> None:
        self.rows = rows

    def get(self, address: str, oid: str) -> str | None:
        return "Cisco IOS Software, C9300 Software"

    def walk(self, address: str, oid: str) -> Mapping[str, bytes | str]:
        return self.rows.get(oid, {})


class NoDetector(VendorDetector):
    def detect(self, address: str) -> Detection:
        return Detection(None, "none", None)


class FakeCt:
    def audit(self, domain: str) -> CtAudit:
        return CtAudit(domain=domain, names=[f"www.{domain}"])


def _orchestrator(
    provider: EnvCredentialProvider = PROVIDER, **kwargs: object
) -> DiscoveryOrchestrator:
    kwargs.setdefault("collector_factory", mock_factory)
    kwargs.setdefault("ssh_prober", FakeSshProbe())
    kwargs.setdefault("tls_prober", FakeTlsProbe(["X25519MLKEM768", "x25519"]))
    return DiscoveryOrchestrator(provider, **kwargs)  # type: ignore[arg-type]


def _target(address: str = "192.0.2.1", *methods: str, vendor: str | None = None) -> HostTarget:
    return HostTarget(address, vendor, normalize_methods(methods))


def test_credential_less_probes() -> None:
    tls = FakeTlsProbe(["X25519MLKEM768", "x25519"])
    snapshot = _orchestrator(NO_CREDS, tls_prober=tls).collect_target(
        _target("192.0.2.1", "ssh_probe", "tls_probe")
    )
    assert snapshot.platform.vendor == "cisco"  # from the SSH banner
    assert snapshot.crypto is None
    assert snapshot.sources == {
        "platform": "ssh_probe",
        "vendor": "ssh_banner",
        "ssh_probe": "ssh_probe",
        "tls_probe": "tls_probe",
        "tls": "tls_probe",
    }
    assert tls.calls == [("192.0.2.1", (443, 8443, 6443, 9443), None)]
    matrix = evaluate_matrix(snapshot).matrix
    assert matrix.tls_probed_groups == ["X25519MLKEM768", "x25519"]
    assert matrix.cnsa_approval is CnsaTier.TRANSITION


def test_hostname_targets_send_sni() -> None:
    tls = FakeTlsProbe(["secp384r1"])
    _orchestrator(NO_CREDS, tls_prober=tls).collect_target(
        _target("fw.example.internal", "tls_probe")
    )
    assert tls.calls[0][2] == "fw.example.internal"


def test_netconf_fills_what_the_cli_did_not_report() -> None:
    certificate = CertificateInfo(public_key_algorithm="ec", curve="secp384r1")
    netconf = FakeModelDriven(
        ModelDrivenResult(
            source="netconf",
            ssh=SSHConfig(enabled=True, kex_algorithms=["curve25519-sha256"]),
            tls=[TLSEndpoint(name="web", key_exchange_groups=["secp384r1"])],
            tls_collected=True,
            certificates=[certificate],
            notes=["openconfig-system:system not available"],
        )
    )
    snapshot = _orchestrator(netconf=netconf).collect_target(
        _target("192.0.2.1", "ssh", "netconf", vendor="cisco")
    )
    assert netconf.seen == [("192.0.2.1", "netops")]
    assert snapshot.crypto is not None and snapshot.crypto.ssh is not None
    # The CLI reported SSH, so it wins; TLS came only from NETCONF.
    assert "curve25519-sha256" not in snapshot.crypto.ssh.kex_algorithms
    assert snapshot.tls_collected and snapshot.crypto.tls[0].name == "web"
    assert snapshot.certificates == [certificate]
    assert snapshot.sources["ssh"] == "ssh_cli"
    assert snapshot.sources["tls_config"] == snapshot.sources["tls"] == "netconf"
    assert snapshot.sources["certificates"] == "netconf"
    assert "netconf: openconfig-system:system not available" in snapshot.notes


def test_model_driven_only_host() -> None:
    restconf = FakeModelDriven(
        ModelDrivenResult(
            source="restconf",
            platform=PlatformInfo(vendor="arista", hostname="leaf1", os_version="4.32"),
            ssh=SSHConfig(enabled=True, kex_algorithms=["ecdh-sha2-nistp384"]),
        )
    )
    snapshot = _orchestrator(restconf=restconf).collect_target(_target("192.0.2.1", "restconf"))
    assert (snapshot.platform.vendor, snapshot.platform.hostname) == ("arista", "leaf1")
    assert snapshot.sources["platform"] == snapshot.sources["ssh"] == "restconf"
    pillars = evaluate_matrix(snapshot).matrix.pillars
    assert pillars["ssh_kex"].source == "restconf"  # type: ignore[index]


def test_partial_failure_becomes_a_note_and_redacts_secrets() -> None:
    netconf = FakeModelDriven(ConnectionError(f"auth failed for netops/{PASSWORD}"))
    snapshot = _orchestrator(NO_CREDS, netconf=netconf).collect_target(
        _target("192.0.2.1", "ssh", "netconf", "tls_probe", vendor="cisco")
    )
    failures = [n for n in snapshot.notes if n.startswith("Discovery method failed")]
    assert any("ssh: No credentials configured" in n for n in failures)
    assert any("netconf: no credentials configured" in n for n in failures)
    assert snapshot.tls_probes

    snapshot = _orchestrator(netconf=netconf).collect_target(
        _target("192.0.2.1", "netconf", "tls_probe", vendor="cisco")
    )
    text = " ".join(snapshot.notes)
    assert "netconf: ConnectionError: auth failed for netops/***" in text
    assert PASSWORD not in text


def test_host_fails_only_when_every_method_fails() -> None:
    orchestrator = _orchestrator(
        NO_CREDS,
        ssh_prober=FakeSshProbe(banner=None),
        tls_prober=FakeTlsProbe(None),
        detector=NoDetector(),  # the CLI path would otherwise read the real SSH banner
    )
    with pytest.raises(HostCollectionError) as info:
        orchestrator.collect_target(_target("192.0.2.1", "ssh", "ssh_probe", "tls_probe"))
    message = str(info.value)
    assert "ssh: Could not identify the vendor" in message
    assert "ssh_probe: No SSH server answered" in message
    # CLI-only plans keep the original error, unchanged.
    with pytest.raises(HostCollectionError, match=r"^No credentials configured for 192\.0\.2\.1"):
        orchestrator.collect_target(_target("192.0.2.1", "ssh", vendor="cisco"))


def test_snmp_lldp_neighbors() -> None:
    rows = {
        LLDP_REM_TABLE_OID: {f"{LLDP_REM_TABLE_OID}.9.0.5.1": b"dist-sw2"},
        LLDP_REM_MAN_ADDR_OID: {f"{LLDP_REM_MAN_ADDR_OID}.3.0.5.1.1.4.10.0.0.2": b"\x02"},
    }
    snapshot = _orchestrator(NO_CREDS, snmp=FakeSnmp(rows)).collect_target(
        _target("192.0.2.1", "snmp")
    )
    assert snapshot.platform.vendor == "cisco"  # sysDescr
    (neighbor,) = snapshot.neighbors
    assert (neighbor.device_id, neighbor.address, neighbor.source) == (
        "dist-sw2",
        "10.0.0.2",
        "snmp",
    )
    assert snapshot.sources["neighbors"] == "snmp"

    with pytest.raises(HostCollectionError, match="snmp: not configured"):
        _orchestrator(NO_CREDS).collect_target(_target("192.0.2.1", "snmp"))


def test_ct_logs_are_opt_in_and_for_dns_names() -> None:
    snapshot = _orchestrator(NO_CREDS, ct_client=FakeCt()).collect_target(
        _target("example.internal", "ct_logs")
    )
    assert snapshot.ct is not None and snapshot.ct.names == ["www.example.internal"]

    disabled = _orchestrator(NO_CREDS)  # NETPQC_ALLOW_CT_LOOKUPS not set
    assert disabled.ct_client is None
    with pytest.raises(HostCollectionError, match="NETPQC_ALLOW_CT_LOOKUPS"):
        disabled.collect_target(_target("example.internal", "ct_logs"))
    snapshot = disabled.collect_target(_target("192.0.2.1", "ct_logs", "tls_probe"))
    assert any("CT logs skipped" in note for note in snapshot.notes)


def test_collect_targets_runs_each_plan() -> None:
    results = _orchestrator(NO_CREDS).collect_targets(
        [_target("192.0.2.1", "tls_probe"), _target("192.0.2.2", "ssh", vendor="cisco")]
    )
    assert not isinstance(results["192.0.2.1"], Exception)
    assert isinstance(results["192.0.2.2"], HostCollectionError)


def test_settings_from_env() -> None:
    settings = DiscoverySettings.from_env(
        {
            "NETPQC_TLS_PROBE_PORTS": "443, 10443",
            "NETPQC_NETCONF_PORT": "2830",
            "NETPQC_RESTCONF_VERIFY_TLS": "false",
            "NETPQC_ALLOW_CT_LOOKUPS": "true",
        }
    )
    assert settings.tls_ports == (443, 10443)
    assert settings.netconf_port == 2830
    assert not settings.restconf_verify_tls and settings.allow_ct_lookups
    with pytest.raises(ValueError, match="invalid port"):
        DiscoverySettings(tls_ports=(70000,))


def test_unknown_methods_are_rejected() -> None:
    with pytest.raises(ValueError, match="telnet"):
        normalize_methods(["ssh", "telnet"])
    assert normalize_methods(None) == {"ssh"}


def test_source_selection_runs_probes_live_without_credentials() -> None:
    assert isinstance(select_snapshot_source({}, NO_CREDS), MockSnapshotSource)
    assert isinstance(
        select_snapshot_source({}, NO_CREDS, frozenset({"ssh", "lldp_crawl"})), MockSnapshotSource
    )
    live = select_snapshot_source({}, NO_CREDS, frozenset({"tls_probe"}))
    assert isinstance(live, DiscoveryOrchestrator)
    assert isinstance(
        select_snapshot_source({"NETPQC_USE_MOCK": "1"}, PROVIDER), MockSnapshotSource
    )
