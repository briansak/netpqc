"""A probe that cannot connect says why, so a missed host can be diagnosed."""

from __future__ import annotations

import errno
import sys

from netpqc.core.vault import EnvCredentialProvider
from netpqc.discovery.methods import HostTarget
from netpqc.discovery.orchestrator import DiscoveryOrchestrator, DiscoverySettings
from netpqc.discovery.ssh_prober import SshProber
from netpqc.discovery.tls_prober import TlsProber

NO_ROUTE = OSError(errno.EHOSTUNREACH, "No route to host")


def no_route(address: str, port: int, timeout: float):
    raise NO_ROUTE


def test_the_ssh_note_carries_the_os_error_text() -> None:
    result = SshProber(connector=no_route).probe("192.0.2.1")
    assert result.notes == ["No SSH server answered: OSError (No route to host)"]


def test_the_tls_prober_remembers_why_a_port_was_unreachable() -> None:
    prober = TlsProber(connector=no_route)
    assert prober.probe("192.0.2.1", 443) is None
    assert prober.unreachable[("192.0.2.1", 443)] == "OSError: No route to host"


def test_a_host_that_returns_nothing_reports_every_reason() -> None:
    orchestrator = DiscoveryOrchestrator(
        EnvCredentialProvider({}),
        DiscoverySettings(tls_ports=(443,)),
        ssh_prober=SshProber(connector=no_route),
        tls_prober=TlsProber(connector=no_route),
    )
    methods = frozenset({"ssh_probe", "tls_probe"})
    (result,) = orchestrator.collect_targets([HostTarget("192.0.2.1", None, methods)]).values()
    assert isinstance(result, Exception)
    text = str(result)
    assert "No route to host" in text
    assert "no TLS listener on ports 443" in text
    if sys.platform == "darwin":
        assert "Local Network" in text
