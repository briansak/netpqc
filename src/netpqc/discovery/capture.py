"""Record what a real server sent to the probes, and replay it later without the server.

``python -m netpqc.discovery.capture`` runs the SSH and TLS probes against a lab host once
and saves every byte the host sent back, in connection order, plus the certificates fetched.
Replaying that file through the same probers gives the same results with no network, so the
parsers and the grading are tested against what a real device or server produced.

A capture holds only what the host sends to anyone who connects: banners, algorithm lists,
public host keys and certificates. Review it before sharing it anyway. A capture depends on
the order of the probe's connections; if the probes change, record it again.
"""

from __future__ import annotations

import argparse
import base64
import json
import socket
import sys
from collections.abc import Sequence
from datetime import date
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from netpqc.discovery.ssh_prober import SshProber
from netpqc.discovery.tls_prober import (
    CertificateFetcher,
    Connector,
    ProbeSocket,
    TlsProber,
    fetch_certificate,
)

SCHEMA_VERSION = 1


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class Exchange(BaseModel):
    """One TCP connection: what the probe sent and what the server answered."""

    model_config = ConfigDict(extra="forbid")

    port: int
    sent: list[str] = Field(default_factory=list)  # base64, one entry per send
    received: str = ""  # base64 of everything the server returned


class FetchedCertificate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    port: int
    der: str | None  # base64 of the leaf certificate
    cipher: str | None
    chain: list[str] = Field(default_factory=list)  # base64 of every certificate sent


class Recording(BaseModel):
    model_config = ConfigDict(extra="forbid")

    port: int
    exchanges: list[Exchange] = Field(default_factory=list)
    certificates: list[FetchedCertificate] = Field(default_factory=list)


class Capture(BaseModel):
    """A lab capture: where it came from, the recorded exchanges, and the checked facts."""

    model_config = ConfigDict(extra="forbid")

    schema_version: int = SCHEMA_VERSION
    name: str
    source: str  # what was probed: image, package and version
    captured_on: date
    description: str = ""
    ssh: Recording | None = None
    tls: list[Recording] = Field(default_factory=list)
    snmp: dict[str, str] = Field(default_factory=dict)  # OID -> reply, when SNMP was read
    # What a person verified about the real server (not copied from the probe's own output),
    # for the replay test to assert. Free-form: keys are agreed with tests/test_lab_fixtures.py.
    facts: dict[str, object] = Field(default_factory=dict)


# -- recording ------------------------------------------------------------------------


class _RecordingSocket:
    def __init__(self, inner: ProbeSocket, exchange: Exchange) -> None:
        self.inner = inner
        self.exchange = exchange
        self._received = bytearray()

    def sendall(self, data: bytes, /) -> None:
        self.exchange.sent.append(_b64(data))
        self.inner.sendall(data)

    def recv(self, size: int, /) -> bytes:
        data = self.inner.recv(size)
        self._received += data
        self.exchange.received = _b64(bytes(self._received))
        return data

    def close(self) -> None:
        self.inner.close()


def _connect(address: str, port: int, timeout: float) -> ProbeSocket:
    sock = socket.create_connection((address, port), timeout=timeout)
    sock.settimeout(timeout)
    return sock


def recording_connector(recording: Recording, inner: Connector = _connect) -> Connector:
    """A connector that notes each connection's traffic in ``recording``."""

    def connect(address: str, port: int, timeout: float) -> ProbeSocket:
        exchange = Exchange(port=port)
        recording.exchanges.append(exchange)  # even when the connection fails
        return _RecordingSocket(inner(address, port, timeout), exchange)

    return connect


def recording_fetcher(
    recording: Recording, inner: CertificateFetcher = fetch_certificate
) -> CertificateFetcher:
    def fetch(
        address: str, port: int, server_name: str | None, timeout: float
    ) -> tuple[bytes | None, str | None, list[bytes]]:
        fetched = inner(address, port, server_name, timeout)
        der, cipher = fetched[0], fetched[1]
        chain = list(fetched[2]) if len(fetched) > 2 else []
        recording.certificates.append(
            FetchedCertificate(
                port=port,
                der=_b64(der) if der else None,
                cipher=cipher,
                chain=[_b64(c) for c in chain],
            )
        )
        return der, cipher, chain

    return fetch


# -- replay ---------------------------------------------------------------------------


class _ReplaySocket:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def sendall(self, data: bytes, /) -> None:
        return None

    def recv(self, size: int, /) -> bytes:
        chunk, self._data = self._data[:size], self._data[size:]
        return chunk

    def close(self) -> None:
        return None


class ReplayExhausted(OSError):
    """The probe opened more connections than were recorded, or on a different port."""


def replay_connector(recording: Recording, *, match_port: bool = True) -> Connector:
    """Answer each connection with the next recorded one, in order.

    With ``match_port`` a connection to a different port than the recorded one fails; the
    scan's SSH probe always uses port 22, so replaying an SSH capture turns the check off.
    """
    pending = list(recording.exchanges)

    def connect(address: str, port: int, timeout: float) -> ProbeSocket:
        if not pending or (match_port and pending[0].port != port):
            raise ReplayExhausted(f"no recorded connection for port {port}; record it again")
        return _ReplaySocket(base64.b64decode(pending.pop(0).received))

    return connect


def replay_fetcher(recording: Recording) -> CertificateFetcher:
    pending = list(recording.certificates)

    def fetch(
        address: str, port: int, server_name: str | None, timeout: float
    ) -> tuple[bytes | None, str | None, list[bytes]]:
        if not pending or pending[0].port != port:
            raise ReplayExhausted(f"no recorded certificate for port {port}; record it again")
        item = pending.pop(0)
        return (
            base64.b64decode(item.der) if item.der else None,
            item.cipher,
            [base64.b64decode(c) for c in item.chain],
        )

    return fetch


def ssh_prober_for(capture: Capture) -> SshProber:
    """A prober that answers from the capture's SSH recording."""
    recording = capture.ssh or Recording(port=22)
    return SshProber(connector=replay_connector(recording, match_port=False))


def tls_prober_for(capture: Capture) -> TlsProber:
    """A prober that answers from the capture's TLS recordings (one per port, in order)."""
    merged = Recording(port=0)
    for recording in capture.tls:
        merged.exchanges += recording.exchanges
        merged.certificates += recording.certificates
    return TlsProber(connector=replay_connector(merged), certificate_fetcher=replay_fetcher(merged))


class ReplaySnmp:
    """``SnmpClient`` answering from the captured OID replies."""

    def __init__(self, replies: dict[str, str]) -> None:
        self.replies = replies

    def get(self, address: str, oid: str) -> str | None:
        return self.replies.get(oid)

    def walk(self, address: str, oid: str) -> dict[str, bytes | str]:
        return {}


def load_capture(path: Path) -> Capture:
    return Capture.model_validate_json(path.read_text())


# -- command line ---------------------------------------------------------------------


def record(
    name: str,
    address: str,
    *,
    source: str,
    description: str = "",
    ssh_port: int | None = 22,
    tls_ports: Sequence[int] = (),
    today: date | None = None,
) -> Capture:
    """Probe a lab host once and keep what it sent."""
    capture = Capture(
        name=name, source=source, description=description, captured_on=today or date.today()
    )
    if ssh_port is not None:
        capture.ssh = Recording(port=ssh_port)
        SshProber(connector=recording_connector(capture.ssh)).probe(address, ssh_port)
    for port in tls_ports:
        recording = Recording(port=port)
        prober = TlsProber(
            connector=recording_connector(recording),
            certificate_fetcher=recording_fetcher(recording),
        )
        prober.probe(address, port)
        capture.tls.append(recording)
    return capture


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Record probe traffic from a lab host for replay tests."
    )
    parser.add_argument("name", help="fixture name, e.g. debian12-openssh")
    parser.add_argument("address", help="lab host (a device you are allowed to scan)")
    parser.add_argument("--source", required=True, help="what this is: image, package, version")
    parser.add_argument("--description", default="")
    parser.add_argument("--ssh-port", type=int, default=22)
    parser.add_argument("--no-ssh", action="store_true")
    parser.add_argument("--tls-port", type=int, action="append", default=[])
    parser.add_argument("--out", type=Path, default=Path("tests/lab"))
    args = parser.parse_args(argv)
    capture = record(
        args.name,
        args.address,
        source=args.source,
        description=args.description,
        ssh_port=None if args.no_ssh else args.ssh_port,
        tls_ports=args.tls_port,
    )
    path: Path = args.out / f"{args.name}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(capture.model_dump(mode="json"), indent=2) + "\n")
    print(f"wrote {path}; add the verified facts by hand before committing", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
