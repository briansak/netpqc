"""A mocked three-host fleet for the NSA CSA PP-26-4956 tests (no network access).

- 10.0.0.1  IOS-XE: TLS 1.3 hybrid ML-KEM + TLS 1.2 fallback, hybrid SSH KEX,
            P-384 keys, IKEv2 with a required ML-KEM-1024 additional key exchange.
            HNDL "low" (transition), TNFL "legacy_cnsa1".
- 10.0.0.2  Catalyst 2960-X (hardware refresh list): TLS 1.2/1.0 with RSA key
            transport, SSH-1.99, RSA-1024 host key. Containment candidate.
- 10.0.0.3  IOS-XE answering IKEv1 only.
"""

from __future__ import annotations

from certgen import make_certificate
from netpqc.collectors.base import PlatformInfo
from netpqc.core.observations import (
    SOURCE_IKE_PROBE,
    SOURCE_SSH_PROBE,
    SOURCE_TLS_PROBE,
    CertificateInfo,
    HostKeyInfo,
    IkeProbeResult,
    SshProbeResult,
    TlsProbeResult,
)
from netpqc.discovery.certs import parse_certificate
from netpqc.evaluators import HostSnapshot

IOS_XE = PlatformInfo(
    vendor="cisco", hostname="edge-1", model="C9300-48P", os_name="IOS-XE", os_version="17.15.01"
)
LEGACY_SWITCH = PlatformInfo(
    vendor="cisco",
    hostname="access-sw",
    model="WS-C2960X-48FPD-L",
    os_name="IOS",
    os_version="15.2(7)E7",
)


def cert(kind: str, hash_name: str) -> CertificateInfo:
    return parse_certificate(make_certificate(kind, hash_name=hash_name))


def hybrid_host() -> HostSnapshot:
    return HostSnapshot(
        platform=IOS_XE,
        tls_probes=[
            TlsProbeResult(
                port=443,
                versions=["TLSv1.3", "TLSv1.2"],
                groups=["X25519MLKEM768", "secp384r1"],
                negotiated_cipher="TLS_AES_256_GCM_SHA384",
                certificate=cert("p384", "sha384"),
            )
        ],
        ssh_probe=SshProbeResult(
            banner="SSH-2.0-Cisco-1.25",
            kex_algorithms=["mlkem768x25519-sha256", "ecdh-sha2-nistp384", "ext-info-s"],
            host_key_algorithms=["ecdsa-sha2-nistp384"],
            encryption_algorithms=["aes256-gcm@openssh.com"],
            mac_algorithms=["hmac-sha2-512"],
            host_keys=[
                HostKeyInfo(
                    algorithm="ecdsa-sha2-nistp384",
                    key_type="ecdsa-sha2-nistp384",
                    bits=384,
                    curve="nistp384",
                )
            ],
        ),
        ike_probe=IkeProbeResult(
            port=500,
            ike_version="2.0",
            accepted_groups=["ecp384"],
            accepted_additional_key_exchanges=["mlkem1024"],
            additional_key_exchange_required=True,
            accepted_encryption=["aes256gcm16"],
            accepted_prf=["prfsha384"],
        ),
        sources={
            "platform": "mock",
            "tls": SOURCE_TLS_PROBE,
            "ssh": SOURCE_SSH_PROBE,
            "ike": SOURCE_IKE_PROBE,
        },
    )


def legacy_host() -> HostSnapshot:
    return HostSnapshot(
        platform=LEGACY_SWITCH,
        tls_probes=[
            TlsProbeResult(
                port=443,
                versions=["TLSv1.2", "TLSv1.0"],
                certificate=cert("rsa2048", "sha256"),
            )
        ],
        ssh_probe=SshProbeResult(
            banner="SSH-1.99-Cisco-1.25",
            kex_algorithms=["diffie-hellman-group14-sha1"],
            host_key_algorithms=["ssh-rsa"],
            host_keys=[HostKeyInfo(algorithm="ssh-rsa", key_type="ssh-rsa", bits=1024)],
        ),
        sources={"platform": "mock", "tls": SOURCE_TLS_PROBE, "ssh": SOURCE_SSH_PROBE},
    )


def ikev1_host() -> HostSnapshot:
    platform = IOS_XE.model_copy(update={"hostname": "vpn-1", "model": "C8300-1N1S"})
    return HostSnapshot(
        platform=platform,
        ike_probe=IkeProbeResult(port=500, ike_version="1.0"),
        sources={"platform": "mock", "ike": SOURCE_IKE_PROBE},
    )


FLEET = {"10.0.0.1": hybrid_host, "10.0.0.2": legacy_host, "10.0.0.3": ikev1_host}


class FleetSource:
    """Snapshot source for the API and CLI: canned snapshots, never the network."""

    mode = "test"

    def collect(self, address: str, vendor: str | None) -> HostSnapshot:
        return FLEET[address]()
