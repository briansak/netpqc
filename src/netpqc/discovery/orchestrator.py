"""Discovery orchestrator: identify, authenticate to, and collect from each host.

Per host (in a worker thread):

1. Vendor: the request's vendor hint, else auto-detect (SNMP sysDescr, then
   SSH banner).
2. Credentials from the credential provider chain.
3. The registered collector for that vendor, with connect and command timeouts.
4. Neighbors from CDP/LLDP (and SNMP cdpCacheTable when an SNMP client is
   set). Recorded only; the runner's LLDP crawl decides what else to scan.

``collect_target`` runs a per-host plan of discovery methods (see
``methods.py``): authenticated CLI, NETCONF and RESTCONF, credential-less SSH,
TLS and IKEv2 probes, SNMP neighbor tables, CT logs and Redfish (BMCs, with
their own scoped credentials, plus a TLS probe of the Redfish port). Their results are merged
into one ``HostSnapshot`` whose ``sources`` say where each part came from. A
method that fails becomes a note; the host fails only if no method returned
anything.

Hosts run concurrently on a thread pool of at most ``max_concurrency``
workers, each bounded by ``host_timeout``. A failure on one host is returned
as that host's result and never affects the others. Error messages are passed
through ``redact`` so they cannot echo a password.

Threads cannot be killed. On ``host_timeout`` the host is reported as failed
and its collector's ``abort()`` closes the session, so the worker ends within
about one command timeout. Probes and NETCONF/RESTCONF have no abort hook;
every socket operation they make is bounded by its own timeout instead.
``collect_many`` returns only once every worker has ended.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import sys
import threading
from collections.abc import Awaitable, Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from functools import partial
from typing import Any, Protocol, TypeVar

from netpqc.collectors.base import (
    BaseCollector,
    CollectorAuthenticationError,
    CollectorError,
    CryptoConfig,
    DeviceCredentials,
    Neighbor,
    PlatformInfo,
    get_collector_class,
)
from netpqc.core.activity import activity
from netpqc.core.allowlist import READ_ONLY_COMMANDS
from netpqc.core.loginguard import LOGIN_FAILED_NOTE, LoginGuard, LoginSkipped, default_guard
from netpqc.core.observations import (
    SOURCE_IKE_PROBE,
    SOURCE_REDFISH,
    SOURCE_SNMP,
    SOURCE_SSH_CLI,
    SOURCE_SSH_PROBE,
    SOURCE_TLS_PROBE,
    CtAudit,
    IkeProbeResult,
    RedfishResult,
    SshProbeResult,
    TlsProbeResult,
)
from netpqc.core.vault import CredentialProvider, redact
from netpqc.discovery.cert_transparency import CrtShClient, ct_lookups_allowed
from netpqc.discovery.fingerprint import (
    METHOD_HINT,
    Detection,
    SnmpClient,
    VendorDetector,
    certificate_detection,
    snmp_detection,
    ssh_banner_detection,
)
from netpqc.discovery.identity import (
    DeviceIdentity,
    identity_from_ssh_banner,
    snmp_identity,
)
from netpqc.discovery.ikev2 import DEFAULT_IKE_PORTS, IkeProber
from netpqc.discovery.lldp import LLDP_REM_MAN_ADDR_OID, LLDP_REM_TABLE_OID, parse_lldp_mib
from netpqc.discovery.methods import HostTarget
from netpqc.discovery.model_driven import ModelDrivenResult, NetconfCollector, RestconfCollector
from netpqc.discovery.neighbors import CDP_CACHE_ENTRY_OID, merge_neighbors, parse_cdp_cache_table
from netpqc.discovery.redfish import DEFAULT_REDFISH_PORTS, RedfishClient
from netpqc.discovery.ssh_prober import SshProber
from netpqc.discovery.tls_prober import DEFAULT_TLS_PORTS, TlsProber
from netpqc.evaluators.collector_adapter import collect_host_snapshot
from netpqc.evaluators.host import HostSnapshot

logger = logging.getLogger(__name__)

# Hard ceiling regardless of configuration, to avoid overwhelming devices
# (and AAA servers) on a shared network.
MAX_CONCURRENCY = 50

CollectorFactory = Callable[[str, DeviceCredentials, str, "DiscoverySettings"], BaseCollector]
HostResult = HostSnapshot | Exception
_MAX_FAILURE_LENGTH = 500
# "No route to host" on a host that is up is how macOS reports a blocked local network.
_LOCAL_NETWORK_HINT = (
    " Hint: if hosts that answer ping fail like this, macOS may be denying this program "
    "local network access; allow the terminal app that runs netpqc under System Settings > "
    "Privacy & Security > Local Network."
)
_T = TypeVar("_T")


class SshProbe(Protocol):
    def probe(self, address: str, port: int = 22) -> SshProbeResult: ...


class TlsProbe(Protocol):
    def probe_ports(
        self, address: str, ports: Sequence[int], server_name: str | None = None
    ) -> list[TlsProbeResult]: ...


class ModelDrivenCollector(Protocol):
    def collect(
        self, address: str, credentials: DeviceCredentials, vendor: str | None = None
    ) -> ModelDrivenResult: ...


class CtClient(Protocol):
    def audit(self, domain: str) -> CtAudit: ...


class IkeProbe(Protocol):
    def probe(self, address: str) -> IkeProbeResult | None: ...


class RedfishProbe(Protocol):
    def probe(
        self, address: str, credentials: DeviceCredentials | None
    ) -> RedfishResult | None: ...


class HostCollectionError(CollectorError):
    """A host could not be collected. The message is safe to store and display.

    ``login_failed`` is set when the cause was a refused login, or one not attempted because
    an earlier attempt was refused (see ``core.loginguard``).
    """

    def __init__(self, message: str, *, login_failed: bool = False) -> None:
        super().__init__(message)
        self.login_failed = login_failed


@dataclass(frozen=True)
class DiscoverySettings:
    max_concurrency: int = MAX_CONCURRENCY
    connect_timeout: float = 5.0  # TCP/SSH connect and authentication
    command_timeout: float = 30.0  # each device command
    # Safety net for the whole host. Netmiko's own timeouts should fire first,
    # so keep this above connect_timeout + commands x command_timeout.
    host_timeout: float = 600.0
    tls_ports: tuple[int, ...] = DEFAULT_TLS_PORTS
    netconf_port: int = 830
    restconf_port: int = 443
    restconf_verify_tls: bool = True
    allow_ct_lookups: bool = False
    ike_ports: tuple[int, ...] = DEFAULT_IKE_PORTS
    ike_timeout: float = 3.0  # each UDP receive
    ike_max_exchanges: int = 64
    redfish_ports: tuple[int, ...] = DEFAULT_REDFISH_PORTS
    redfish_verify_tls: bool = True
    redfish_ca_file: str | None = None

    def __post_init__(self) -> None:
        if not 1 <= self.max_concurrency <= MAX_CONCURRENCY:
            raise ValueError(f"max_concurrency must be between 1 and {MAX_CONCURRENCY}")
        for name in ("connect_timeout", "command_timeout", "host_timeout", "ike_timeout"):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")
        if not 1 <= self.ike_max_exchanges <= 256:
            raise ValueError("ike_max_exchanges must be between 1 and 256")
        ports = (*self.tls_ports, *self.ike_ports, *self.redfish_ports)
        for port in (*ports, self.netconf_port, self.restconf_port):
            if not 1 <= port <= 65535:
                raise ValueError(f"invalid port {port}")
        if self.host_timeout < self.collector_budget():
            logger.warning(
                "host_timeout %gs is below the collector's own worst case (about %gs); "
                "slow hosts will be aborted before their commands finish",
                self.host_timeout,
                self.collector_budget(),
            )

    def collector_budget(self) -> float:
        """Rough worst case for one host from the collector timeouts alone.

        TCP connect, SSH banner and authentication (one connect timeout each),
        then every allowlisted command at the full command timeout.
        """
        return 3 * self.connect_timeout + len(READ_ONLY_COMMANDS) * self.command_timeout

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> DiscoverySettings:
        env = os.environ if environ is None else environ
        defaults = cls()

        def ports(name: str, default: tuple[int, ...]) -> tuple[int, ...]:
            value = env.get(name, "")
            return tuple(int(p) for p in value.split(",") if p.strip()) or default

        def verify(name: str) -> bool:
            return env.get(name, "true").strip().lower() not in {"0", "false", "no", "off"}

        return cls(
            max_concurrency=int(env.get("NETPQC_MAX_CONCURRENCY", defaults.max_concurrency)),
            connect_timeout=float(env.get("NETPQC_CONNECT_TIMEOUT", defaults.connect_timeout)),
            command_timeout=float(env.get("NETPQC_COMMAND_TIMEOUT", defaults.command_timeout)),
            host_timeout=float(env.get("NETPQC_HOST_TIMEOUT", defaults.host_timeout)),
            tls_ports=ports("NETPQC_TLS_PROBE_PORTS", defaults.tls_ports),
            netconf_port=int(env.get("NETPQC_NETCONF_PORT", defaults.netconf_port)),
            restconf_port=int(env.get("NETPQC_RESTCONF_PORT", defaults.restconf_port)),
            restconf_verify_tls=verify("NETPQC_RESTCONF_VERIFY_TLS"),
            allow_ct_lookups=ct_lookups_allowed(env),
            ike_ports=ports("NETPQC_IKE_PORTS", defaults.ike_ports),
            ike_timeout=float(env.get("NETPQC_IKE_TIMEOUT", defaults.ike_timeout)),
            ike_max_exchanges=int(env.get("NETPQC_IKE_MAX_EXCHANGES", defaults.ike_max_exchanges)),
            redfish_ports=ports("NETPQC_REDFISH_PORTS", defaults.redfish_ports),
            redfish_verify_tls=verify("NETPQC_REDFISH_VERIFY_TLS"),
            redfish_ca_file=env.get("NETPQC_REDFISH_CA_FILE") or None,
        )


def _default_collector_factory(
    address: str, credentials: DeviceCredentials, vendor: str, settings: DiscoverySettings
) -> BaseCollector:
    collector_class = get_collector_class(vendor)
    return collector_class(
        address,
        credentials,
        timeout=settings.command_timeout,
        connect_timeout=settings.connect_timeout,
    )


class DiscoveryOrchestrator:
    """Live snapshot source. Implements the runner's batch ``collect_many``."""

    mode = "live"

    def __init__(
        self,
        credentials: CredentialProvider,
        settings: DiscoverySettings | None = None,
        *,
        detector: VendorDetector | None = None,
        snmp: SnmpClient | None = None,
        collector_factory: CollectorFactory = _default_collector_factory,
        ssh_prober: SshProbe | None = None,
        tls_prober: TlsProbe | None = None,
        netconf: ModelDrivenCollector | None = None,
        restconf: ModelDrivenCollector | None = None,
        ct_client: CtClient | None = None,
        ike_prober: IkeProbe | None = None,
        redfish: RedfishProbe | None = None,
        login_guard: LoginGuard | None = None,
    ) -> None:
        self.credentials = credentials
        # Shared by every scan in the process, so a rescan sees an earlier refusal.
        self.login_guard = login_guard or default_guard()
        self.settings = settings = settings or DiscoverySettings()
        self.snmp = snmp
        self.detector = detector or VendorDetector(
            connect_timeout=settings.connect_timeout, snmp=snmp
        )
        self.collector_factory = collector_factory
        self.ssh_prober = ssh_prober or SshProber(timeout=settings.connect_timeout)
        self.tls_prober = tls_prober or TlsProber(timeout=settings.connect_timeout)
        self.netconf = netconf or NetconfCollector(
            port=settings.netconf_port, timeout=settings.command_timeout
        )
        self.restconf = restconf or RestconfCollector(
            port=settings.restconf_port,
            timeout=settings.command_timeout,
            verify_tls=settings.restconf_verify_tls,
        )
        if ct_client is None and settings.allow_ct_lookups:
            ct_client = CrtShClient()
        self.ct_client = ct_client
        self.ike_prober = ike_prober or IkeProber(
            timeout=settings.ike_timeout,
            ports=settings.ike_ports,
            max_exchanges=settings.ike_max_exchanges,
        )
        self.redfish = redfish or RedfishClient(
            ports=settings.redfish_ports,
            timeout=settings.command_timeout,
            verify_tls=settings.redfish_verify_tls,
            ca_file=settings.redfish_ca_file,
        )
        # Collector per address while it runs, so a timeout can abort it.
        self._active: dict[str, BaseCollector] = {}
        self._active_lock = threading.Lock()

    # -- one host (runs in a worker thread) -------------------------------

    def collect(self, address: str, vendor: str | None) -> HostSnapshot:
        notes: list[str] = []
        if vendor is None:
            detection = self.detector.detect(address)
            if detection.vendor is None:
                raise HostCollectionError(
                    f"Could not identify the vendor of {address} (no SNMP sysDescr or "
                    "recognizable SSH banner); add a vendor hint"
                )
            vendor = detection.vendor
            notes.append(f"Vendor {vendor!r} detected via {detection.method}.")

        credentials = self.credentials.get(address, vendor)
        if credentials is None:
            raise HostCollectionError(f"No credentials configured for {address} ({vendor})")

        try:
            collector = self.collector_factory(address, credentials, vendor, self.settings)
            with self._active_lock:
                self._active[address] = collector
            try:
                with self.login_guard.login(address, credentials):
                    collector.connect()  # the one login attempt for this host
                try:
                    snapshot = collect_host_snapshot(collector)
                finally:
                    collector.disconnect()
            finally:
                with self._active_lock:
                    self._active.pop(address, None)
        except (CollectorAuthenticationError, LoginSkipped) as exc:
            raise HostCollectionError(redact(str(exc), credentials), login_failed=True) from None
        except Exception as exc:
            # "from None" drops the original traceback, which could hold secrets.
            message = redact(f"{type(exc).__name__}: {exc}", credentials)
            raise HostCollectionError(message) from None

        neighbors = list(snapshot.neighbors)
        if self.snmp is not None:
            try:
                rows = self.snmp.walk(address, CDP_CACHE_ENTRY_OID)
                neighbors = merge_neighbors(neighbors, parse_cdp_cache_table(rows))
            except Exception as exc:  # optional data; never fails the host
                notes.append(f"SNMP cdpCacheTable walk failed ({type(exc).__name__}).")

        if neighbors:
            notes.append(
                f"{len(neighbors)} neighbor(s) recorded; not scanned unless the scan "
                "enables lldp_crawl."
            )
        sources = {"platform": SOURCE_SSH_CLI, "ssh": SOURCE_SSH_CLI, "boot": SOURCE_SSH_CLI}
        if snapshot.tls_collected:
            sources["tls_config"] = sources["tls"] = SOURCE_SSH_CLI
        if snapshot.ipsec_collected:
            sources["ipsec"] = SOURCE_SSH_CLI
        if neighbors:
            sources["neighbors"] = SOURCE_SSH_CLI
        if snapshot.protocol_configs:
            sources["protocols"] = SOURCE_SSH_CLI
        return snapshot.model_copy(
            update={
                "neighbors": neighbors,
                "notes": [*snapshot.notes, *notes],
                "sources": {**sources, **snapshot.sources},
            }
        )

    def collect_target(self, target: HostTarget) -> HostSnapshot:
        """Run the host's discovery plan and merge everything into one snapshot."""
        return _TargetCollection(self, target).run()

    def abort(self, address: str) -> bool:
        """Abort the running collection for ``address``, if any, without blocking."""
        with self._active_lock:
            collector = self._active.get(address)
        if collector is None:
            return False
        # abort() is meant not to block, but a thread keeps a faulty one off the event loop.
        threading.Thread(
            target=collector.abort, name=f"netpqc-abort-{address}", daemon=True
        ).start()
        return True

    # -- many hosts ----------------------------------------------------------

    def collect_many(self, hosts: Sequence[tuple[str, str | None]]) -> dict[str, HostResult]:
        """Collect every host concurrently (CLI only). Call without a running event loop."""
        return asyncio.run(self._gather([(a, partial(self.collect, a, v)) for a, v in hosts]))

    def collect_targets(self, targets: Sequence[HostTarget]) -> dict[str, HostResult]:
        """``collect_many`` with a discovery plan per host."""
        return asyncio.run(
            self._gather([(t.address, partial(self.collect_target, t)) for t in targets])
        )

    async def _gather(
        self, jobs: Sequence[tuple[str, Callable[[], HostSnapshot]]]
    ) -> dict[str, HostResult]:
        cap = self.settings.max_concurrency
        # asyncio.to_thread uses the loop's default executor; size it to the cap
        # (the stock executor is smaller than 50 on most machines).
        asyncio.get_running_loop().set_default_executor(
            ThreadPoolExecutor(max_workers=cap, thread_name_prefix="netpqc-collect")
        )
        semaphore = asyncio.Semaphore(cap)

        async def one(address: str, job: Callable[[], HostSnapshot]) -> tuple[str, HostResult]:
            async with semaphore:
                try:
                    pending: Awaitable[HostSnapshot] = asyncio.to_thread(job)
                    snapshot = await asyncio.wait_for(pending, timeout=self.settings.host_timeout)
                except TimeoutError:
                    # The worker thread cannot be killed; closing its session ends it.
                    self.abort(address)
                    return address, HostCollectionError(
                        f"Timed out after {self.settings.host_timeout:g}s collecting {address}"
                    )
                except Exception as exc:
                    return address, exc
                return address, snapshot

        return dict(await asyncio.gather(*(one(address, job) for address, job in jobs)))


def _is_ip(address: str) -> bool:
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return False
    return True


class _TargetCollection:
    """State for one ``collect_target`` call (runs in a worker thread)."""

    def __init__(self, orchestrator: DiscoveryOrchestrator, target: HostTarget) -> None:
        self.o = orchestrator
        self.target = target
        self.address = target.address
        self.vendor = target.vendor
        # How the vendor became known: a hint, a detection signal or the device itself.
        self.vendor_source: str | None = METHOD_HINT if target.vendor else None
        self._inferred = False  # the vendor came from a medium-confidence detection
        self.notes: list[str] = []
        self.failures: list[str] = []
        self.login_failures: set[str] = set()  # entries of `failures` caused by a refused login
        self.sources: dict[str, str] = {}
        self.identity: DeviceIdentity | None = None

    def _identify(self, detection: Detection | None) -> None:
        """Adopt a detection when the vendor is still unknown, and say how."""
        if detection is None or detection.vendor is None:
            return
        # A stronger signal replaces an inferred vendor; a hint or the device itself stays.
        if self.vendor is not None and not (self._inferred and detection.confidence == "high"):
            return
        self.vendor = detection.vendor
        self.vendor_source = detection.method
        self._inferred = detection.confidence != "high"
        note = f"Vendor {detection.vendor!r} detected via {detection.method}"
        if detection.confidence != "high":
            note += f" ({detection.confidence} confidence)"
        self.notes.append(f"{note}.")

    def _fail(self, method: str, message: str, *, login: bool = False) -> None:
        failure = f"{method}: {message}"[:_MAX_FAILURE_LENGTH]
        self.failures.append(failure)
        if login:
            self.login_failures.add(failure)

    def _label(self, method: str) -> tuple[str, str]:
        """The service shown on the dashboard for a discovery step, and its port."""
        s = self.o.settings

        def ports(prefix: str, numbers: Iterable[int]) -> str:
            return ", ".join(f"{prefix}/{n}" for n in numbers)

        labels = {
            "ssh_probe": ("SSH banner probe", "tcp/22"),
            "snmp": ("SNMP LLDP/CDP walk", "udp/161"),
            "ssh": ("SSH CLI collection", "tcp/22"),
            "netconf": ("NETCONF", ""),
            "restconf": ("RESTCONF", ""),
            "tls_probe": ("TLS probe", ports("tcp", s.tls_ports)),
            "ct_logs": ("Certificate Transparency search", "crt.sh"),
            "ikev2": ("IKEv2 probe", ports("udp", s.ike_ports)),
            "redfish": ("Redfish BMC", ports("tcp", s.redfish_ports)),
            "redfish_tls": ("Redfish TLS probe", ""),
        }
        return labels.get(method, (method, ""))

    @contextmanager
    def _track(self, method: str) -> Iterator[None]:
        """Show the step on the dashboard; a recorded failure marks it failed."""
        label, detail = self._label(method)
        failures = len(self.failures)
        with activity(self.address, label, detail) as step:
            yield
            if len(self.failures) > failures:
                step.fail()

    def _step(self, method: str, call: Callable[..., _T], *args: Any) -> _T:
        with self._track(method):
            return call(*args)

    def run(self) -> HostSnapshot:
        methods = self.target.methods
        ssh_probe = self._step("ssh_probe", self._ssh_probe) if "ssh_probe" in methods else None
        snmp_neighbors = self._step("snmp", self._snmp) if "snmp" in methods else None

        cli: HostSnapshot | None = None
        if "ssh" in methods:
            try:
                with self._track("ssh"):
                    cli = self.o.collect(self.address, self.vendor)
            except HostCollectionError as exc:
                if not methods - {"ssh", "lldp_crawl"}:
                    raise  # CLI-only plan: same behavior as collect()
                self._fail("ssh", str(exc), login=exc.login_failed)
            else:
                self.vendor = cli.platform.vendor
                self.vendor_source = SOURCE_SSH_CLI  # the device says what it is

        model_driven = [
            result
            for method in ("netconf", "restconf")
            if method in methods
            and (result := self._step(method, self._model_driven, method)) is not None
        ]
        tls_probes = self._step("tls_probe", self._tls_probe) if "tls_probe" in methods else []
        for probe in tls_probes:
            if self.vendor is None and probe.certificate is not None:
                cert = probe.certificate
                self._identify(certificate_detection(cert.subject, cert.issuer))
        ct = self._step("ct_logs", self._ct) if "ct_logs" in methods else None
        ike = self._step("ikev2", self._ike) if "ikev2" in methods else None
        redfish = self._step("redfish", self._redfish) if "redfish" in methods else None
        redfish_tls = (
            self._step("redfish_tls", self._redfish_tls, redfish, tls_probes) if redfish else []
        )

        found = cli or model_driven or tls_probes or ct or ike or redfish
        if not (found or snmp_neighbors is not None) and not (ssh_probe and ssh_probe.banner):
            detail = "; ".join([*self.failures, *self.notes])
            hint = (
                _LOCAL_NETWORK_HINT
                if sys.platform == "darwin" and "No route to host" in detail
                else ""
            )
            raise HostCollectionError(
                f"No discovery method returned data: {detail}"[: _MAX_FAILURE_LENGTH - len(hint)]
                + hint
                if detail
                else "No discovery method returned data"
            )
        snapshot = cli or self._snapshot_from(model_driven, ssh_probe, redfish)
        if cli is not None:
            snapshot = self._fill_gaps(snapshot, model_driven)
        self.sources = {**snapshot.sources, **self.sources}

        neighbors = merge_neighbors(
            snapshot.neighbors, *(r.neighbors for r in model_driven), snmp_neighbors or []
        )
        if neighbors and "neighbors" not in self.sources:
            self.sources["neighbors"] = ",".join(sorted({n.source for n in neighbors if n.source}))
        certificates = [c for r in model_driven for c in r.certificates]
        if certificates:
            self.sources["certificates"] = model_driven[0].source
        if ssh_probe is not None:
            self.sources["ssh_probe"] = SOURCE_SSH_PROBE
        if "tls_probe" in methods or redfish_tls:
            self.sources["tls_probe"] = SOURCE_TLS_PROBE
            if tls_probes or redfish_tls or "tls" not in self.sources:
                self.sources["tls"] = SOURCE_TLS_PROBE
        if "ikev2" in methods:
            self.sources["ike"] = SOURCE_IKE_PROBE
        if redfish is not None:
            self.sources["redfish"] = SOURCE_REDFISH
            self.notes += [f"redfish: {note}" for note in redfish.notes]
        for result in model_driven:
            self.notes += [f"{result.source}: {note}" for note in result.notes]
        self.notes += [
            f"{LOGIN_FAILED_NOTE if failure in self.login_failures else 'Discovery method failed'}"
            f": {failure}"
            for failure in self.failures
        ]
        vendor_source = self.vendor_source or self.sources.get("platform")
        if snapshot.platform.vendor != "unknown" and vendor_source:
            self.sources["vendor"] = vendor_source
        return snapshot.model_copy(
            update={
                "neighbors": neighbors,
                "ssh_probe": ssh_probe,
                "tls_probes": [*tls_probes, *redfish_tls],
                "ct": ct,
                "ike_probe": ike,
                "redfish": redfish,
                "certificates": [*snapshot.certificates, *certificates],
                "sources": self.sources,
                "notes": [*snapshot.notes, *self.notes],
            }
        )

    # -- methods -------------------------------------------------------------------

    def _ssh_probe(self) -> SshProbeResult:
        result = self.o.ssh_prober.probe(self.address)
        if result.banner is None:
            self._fail("ssh_probe", "; ".join(result.notes) or "no SSH server answered")
        else:
            self._identify(ssh_banner_detection(result.banner))
            if self.vendor == "linux":
                self.identity = self.identity or identity_from_ssh_banner(result.banner)
        return result

    def _snmp(self) -> list[Neighbor] | None:
        snmp = self.o.snmp
        if snmp is None:
            self._fail("snmp", "not configured (install netpqc[snmp] and set NETPQC_SNMP_*)")
            return None
        try:
            if self.vendor is None or self._inferred:
                self._identify(snmp_detection(snmp, self.address))
            if self.vendor is not None:
                self.identity = snmp_identity(snmp, self.address, self.vendor) or self.identity
            lldp = parse_lldp_mib(
                snmp.walk(self.address, LLDP_REM_TABLE_OID),
                snmp.walk(self.address, LLDP_REM_MAN_ADDR_OID),
            )
            cdp = parse_cdp_cache_table(snmp.walk(self.address, CDP_CACHE_ENTRY_OID))
        except Exception as exc:
            self._fail("snmp", type(exc).__name__)
            return None
        neighbors = merge_neighbors(
            lldp, [n.model_copy(update={"source": SOURCE_SNMP}) for n in cdp]
        )
        self.notes.append(f"SNMP: {len(neighbors)} LLDP/CDP neighbor(s).")
        return neighbors

    def _model_driven(self, method: str) -> ModelDrivenResult | None:
        collector = self.o.netconf if method == "netconf" else self.o.restconf
        # Vendor-specific overrides apply first, then NETPQC_DEVICE_NETCONF_* etc.
        credentials = self.o.credentials.get(self.address, self.vendor or method)
        if credentials is None:
            self._fail(method, "no credentials configured")
            return None
        try:
            with self.o.login_guard.login(self.address, credentials):
                return collector.collect(self.address, credentials, self.vendor)
        except (CollectorAuthenticationError, LoginSkipped) as exc:
            self._fail(method, redact(str(exc), credentials), login=True)
            return None
        except Exception as exc:
            self._fail(method, redact(f"{type(exc).__name__}: {exc}", credentials))
            return None

    def _tls_probe(self) -> list[TlsProbeResult]:
        server_name = None if _is_ip(self.address) else self.address
        try:
            probes = self.o.tls_prober.probe_ports(
                self.address, self.o.settings.tls_ports, server_name
            )
        except Exception as exc:
            self._fail("tls_probe", type(exc).__name__)
            return []
        if not probes:
            ports = ", ".join(str(p) for p in self.o.settings.tls_ports)
            reasons = getattr(self.o.tls_prober, "unreachable", {})
            why = "; ".join(
                f"{port}: {reasons[(self.address, port)]}"
                for port in self.o.settings.tls_ports
                if (self.address, port) in reasons
            )
            self.notes.append(
                f"TLS probe: no TLS listener on ports {ports}." + (f" ({why})" if why else "")
            )
        return probes

    def _ct(self) -> CtAudit | None:
        if _is_ip(self.address):
            self.notes.append("CT logs skipped: they are searched by DNS name, not IP address.")
            return None
        if self.o.ct_client is None:
            self._fail("ct_logs", "disabled; set NETPQC_ALLOW_CT_LOOKUPS=true to allow crt.sh")
            return None
        try:
            return self.o.ct_client.audit(self.address)
        except Exception as exc:
            self._fail("ct_logs", f"{type(exc).__name__}: {exc}")
            return None

    def _ike(self) -> IkeProbeResult | None:
        try:
            result = self.o.ike_prober.probe(self.address)
        except Exception as exc:
            self._fail("ikev2", type(exc).__name__)
            return None
        if result is None:
            ports = ", ".join(str(p) for p in self.o.settings.ike_ports)
            self.notes.append(f"IKEv2 probe: no IKE responder on UDP {ports}.")
        return result

    def _redfish(self) -> RedfishResult | None:
        # BMC credentials only: never the network devices' default credentials.
        credentials = self.o.credentials.get_scoped(self.address, "redfish")
        try:
            result = self._redfish_probe(credentials)
        except Exception as exc:
            self._fail("redfish", redact(f"{type(exc).__name__}: {exc}", credentials))
            return None
        if result is None:
            ports = ", ".join(str(p) for p in self.o.settings.redfish_ports)
            self.notes.append(f"Redfish: no service root on ports {ports}.")
        return result

    def _redfish_probe(self, credentials: DeviceCredentials | None) -> RedfishResult | None:
        """The Redfish probe, with the BMC login behind the login guard.

        A BMC login that is barred (refused earlier) still gets the anonymous part of the
        probe: the service root and the TLS listener need no account.
        """
        if credentials is None:
            return self.o.redfish.probe(self.address, None)
        try:
            with self.o.login_guard.login(self.address, credentials) as attempt:
                result = self.o.redfish.probe(self.address, credentials)
                if result is not None and result.authentication_failed:
                    attempt.rejected()
                elif result is None or not result.authenticated:
                    attempt.inconclusive()  # no service, or the login was never presented
                return result
        except LoginSkipped as exc:
            self.notes.append(f"Redfish login skipped: {exc}.")
            return self.o.redfish.probe(self.address, None)

    def _redfish_tls(
        self, redfish: RedfishResult, existing: list[TlsProbeResult]
    ) -> list[TlsProbeResult]:
        """TLS posture of the Redfish listener, unless tls_probe already covered its port."""
        if any(p.port == redfish.port for p in existing):
            return []
        server_name = None if _is_ip(self.address) else self.address
        try:
            return self.o.tls_prober.probe_ports(self.address, [redfish.port], server_name)
        except Exception as exc:
            self._fail("redfish", f"TLS probe of port {redfish.port}: {type(exc).__name__}")
            return []

    # -- merging -------------------------------------------------------------------

    def _snapshot_from(
        self,
        results: list[ModelDrivenResult],
        ssh_probe: SshProbeResult | None,
        redfish: RedfishResult | None = None,
    ) -> HostSnapshot:
        """Snapshot for a host without CLI data (model-driven and/or probes only)."""
        platform = next((r.platform for r in results if r.platform), None)
        if platform is not None:
            self.sources["platform"] = next(r.source for r in results if r.platform)
        elif redfish is not None and (redfish.vendor or redfish.model):
            platform = PlatformInfo(
                vendor=self.vendor or (redfish.vendor or "unknown").lower(),
                model=redfish.model or redfish.product,
                os_name=redfish.product,
                os_version=redfish.firmware_version,
            )
            self.sources["platform"] = SOURCE_REDFISH
        else:
            identity = self.identity
            if identity is not None and identity.vendor != self.vendor:
                identity = None  # read for a vendor the host was later found not to be
            if identity is not None:
                platform = PlatformInfo(
                    vendor=identity.vendor,
                    model=identity.model,
                    os_name=identity.os_name,
                    os_version=identity.os_version,
                )
                self.sources["platform"] = identity.method
            else:
                platform = PlatformInfo(vendor=self.vendor or "unknown")
                if ssh_probe and ssh_probe.banner:
                    self.sources["platform"] = SOURCE_SSH_PROBE
        ssh = next((r for r in results if r.ssh), None)
        tls = next((r for r in results if r.tls_collected), None)
        crypto = None
        if ssh or tls:
            crypto = CryptoConfig(
                ssh=ssh.ssh if ssh else None,
                tls=tls.tls if tls else [],
                tls_collected=tls is not None,
            )
        if ssh:
            self.sources["ssh"] = ssh.source
        if tls:
            self.sources["tls_config"] = self.sources["tls"] = tls.source
        return HostSnapshot(platform=platform, crypto=crypto, tls_collected=tls is not None)

    def _fill_gaps(self, snapshot: HostSnapshot, results: list[ModelDrivenResult]) -> HostSnapshot:
        """Add model-driven data for what the CLI did not report."""
        crypto = snapshot.crypto or CryptoConfig()
        update: dict[str, object] = {}
        ssh = next((r for r in results if r.ssh), None)
        if crypto.ssh is None and ssh:
            update["ssh"] = ssh.ssh
            self.sources["ssh"] = ssh.source
        tls = next((r for r in results if r.tls_collected), None)
        tls_collected = snapshot.tls_collected
        if not snapshot.tls_collected and tls:
            update.update(tls=tls.tls, tls_collected=True)
            self.sources["tls_config"] = self.sources["tls"] = tls.source
            tls_collected = True
        if not update:
            return snapshot
        return snapshot.model_copy(
            update={"crypto": crypto.model_copy(update=update), "tls_collected": tls_collected}
        )
