"""Signatures on the running software: every signed part parsed, rated, and reported."""

from __future__ import annotations

import pytest

from netpqc.api.report import _report_host
from netpqc.collectors.base import BootIntegrity, PlatformInfo, SignedComponent
from netpqc.collectors.cisco import parse_software_authenticity
from netpqc.core.observations import SOURCE_SSH_PROBE, SshProbeResult
from netpqc.db.models import CnsaTier, EvalStandard, FindingCategory, Host, PQCStatus, ScanHost
from netpqc.evaluators import HostSnapshot
from netpqc.evaluators.cnsa2 import (
    SOFTWARE_SIGNATURE_CODE,
    _rate_signature,
    evaluate_matrix,
)
from netpqc.standards import default_catalog

CNSA = EvalStandard.CNSA_2_0
PLATFORM = PlatformInfo(vendor="cisco", os_name="IOS-XE", os_version="26.02.01", model="C9K")

# The article's sample of ``show software authenticity running`` (public Cisco documentation):
# six PACKAGE blocks, the SYSTEM IMAGE (ML-DSA-87), ROMMON (LMS) and the Microloader (HMAC).
ARTICLE_SAMPLE = """\
PACKAGE cisco9k-guestshell.BLD_POLARIS_DEV_LATEST_20260804_003747.SSA.pkg
---------------------------------------------------------------------------
Image type                    : Special
    Signer Information
        Common Name           : CiscoSystems
        Organization Unit     : IOS-XE
    Certificate Serial Number : 6AB2DF05
    Hash Algorithm            : SHA512
    Signature Algorithm       : MLDSA87
    Key Version               : A

    Verifier Information
        Verifier Name         : rp_base
        Verifier Version      : BLD_POLARIS_DEV_LATEST_20260804_003747

PACKAGE cisco9k-rpbase.BLD_POLARIS_DEV_LATEST_20260804_003747.SSA.pkg
---------------------------------------------------------------------
Image type                    : Special
    Signer Information
        Common Name           : CiscoSystems
    Hash Algorithm            : SHA512
    Signature Algorithm       : MLDSA87

    Verifier Information
        Verifier Name         : rp_base

PACKAGE cisco9k-srdriver.BLD_POLARIS_DEV_LATEST_20260804_003747.SSA.pkg
-----------------------------------------------------------------------
Image type                    : Special
    Signer Information
        Common Name           : CiscoSystems
    Hash Algorithm            : SHA512
    Signature Algorithm       : MLDSA87

    Verifier Information
        Verifier Name         : rp_base

PACKAGE cisco9k-webui.BLD_POLARIS_DEV_LATEST_20260804_003747.SSA.pkg
--------------------------------------------------------------------
Image type                    : Special
    Signer Information
        Common Name           : CiscoSystems
    Hash Algorithm            : SHA512
    Signature Algorithm       : MLDSA87

    Verifier Information
        Verifier Name         : rp_base

PACKAGE cisco9k-lni.BLD_POLARIS_DEV_LATEST_20260804_003747.SSA.pkg
------------------------------------------------------------------
Image type                    : Special
    Signer Information
        Common Name           : CiscoSystems
    Hash Algorithm            : SHA512
    Signature Algorithm       : MLDSA87

    Verifier Information
        Verifier Name         : rp_base

PACKAGE cisco9k-cc_srdriver.BLD_POLARIS_DEV_LATEST_20260804_003747.SSA.pkg
--------------------------------------------------------------------------
Image type                    : Special
    Signer Information
        Common Name           : CiscoSystems
    Hash Algorithm            : SHA512
    Signature Algorithm       : MLDSA87

    Verifier Information
        Verifier Name         : rp_base

SYSTEM IMAGE
------------
Image type                    : Special
    Signer Information
        Common Name           : CiscoSystems
    Hash Algorithm            : SHA512
    Signature Algorithm       : MLDSA
    MLDSA Variant             : 87

    Verifier Information
        Verifier Name         : ROMMON
        Verifier Version      : Version 26.2.1r

ROMMON
------
Image type                    : Production
    Signer Information
        Common Name           : CiscoSystems
    Hash Algorithm            : SHA512
    Signature Algorithm       : LMS
    LMS Mode                  : LMS_SHA256_M24_H20
    LMS Hash Algorithm        : SHA-256/192

    Verifier Information
        Verifier Name         : Microloader

Microloader
-----------
Image type                    : Release
    Signer Information
        Common Name           : CiscoSystems
    Hash Algorithm            : SHA512
    Signature Algorithm       : HMAC

    Verifier Information
        Verifier Name         : Hardware Anchor
        Verifier Version      : F01378R25.00a833cba2026-04-03
"""

# A physical Catalyst 9200CX (IOS-XE 26.02.01): one PACKAGE block, RSA-2048 with SHA-512.
CATALYST_9200CX = """\
PACKAGE cat9k_lite-rpbase.26.02.01.SPA.pkg
--------------------------------------------
Image type                    : Production
    Signer Information
        Common Name           : CiscoSystems
        Organization Unit     : IOS-XE
        Organization Name     : CiscoSystems
    Certificate Serial Number : 6AB2DF05
    Hash Algorithm            : SHA512
    Signature Algorithm       : 2048-bit RSA
    Key Version               : A
"""


def _component(
    name: str, algorithm: str | None, hash_name: str | None = "SHA512"
) -> SignedComponent:
    return SignedComponent(
        name=name,
        image_type="Production",
        signature_algorithm=algorithm,
        hash_algorithm=hash_name,
        signer="CiscoSystems",
    )


def _snapshot(*, boot: BootIntegrity | None = None) -> HostSnapshot:
    probe = SshProbeResult(
        banner="SSH-2.0-x",
        kex_algorithms=["mlkem1024nistp384-sha384"],
        host_key_algorithms=["ssh-mldsa-87"],
        encryption_algorithms=["aes256-gcm@openssh.com"],
        mac_algorithms=["hmac-sha2-512"],
    )
    return HostSnapshot(
        platform=PLATFORM,
        ssh_probe=probe,
        boot=boot,
        sources={"ssh": SOURCE_SSH_PROBE},
    )


def test_every_package_block_is_parsed() -> None:
    boot = parse_software_authenticity(ARTICLE_SAMPLE)
    names = [c.name for c in boot.components]
    assert len(boot.components) == 9
    assert names[0] == "cisco9k-guestshell.BLD_POLARIS_DEV_LATEST_20260804_003747.SSA.pkg"
    assert names[1] == "cisco9k-rpbase.BLD_POLARIS_DEV_LATEST_20260804_003747.SSA.pkg"
    assert names[-3:] == ["SYSTEM IMAGE", "ROMMON", "Microloader"]
    assert {c.signature_algorithm for c in boot.components[:6]} == {"MLDSA87"}


def test_article_components_keep_their_own_signatures() -> None:
    boot = parse_software_authenticity(ARTICLE_SAMPLE)
    by_name = {c.name: c for c in boot.components}
    system = by_name["SYSTEM IMAGE"]
    assert (system.signature_algorithm, system.variant) == ("MLDSA87", "87")
    assert by_name["ROMMON"].signature_algorithm == "LMS"
    assert by_name["ROMMON"].variant == "LMS_SHA256_M24_H20"
    assert by_name["Microloader"].signature_algorithm == "HMAC"
    assert by_name["Microloader"].variant is None
    assert by_name["Microloader"].verifier == "Hardware Anchor"
    # The top-level fields still describe the system image, as before.
    assert boot.image_signed is True
    assert (boot.signature_algorithm, boot.hash_algorithm) == ("MLDSA87", "SHA512")


def test_physical_catalyst_9200cx_block() -> None:
    boot = parse_software_authenticity(CATALYST_9200CX)
    assert len(boot.components) == 1
    component = boot.components[0]
    assert component.name == "cat9k_lite-rpbase.26.02.01.SPA.pkg"
    assert component.signature_algorithm == "2048-bit RSA"
    assert component.hash_algorithm == "SHA512"
    assert component.signer == "CiscoSystems"
    assert component.image_type == "Production"
    assert boot.image_signed is True


def test_unavailable_and_empty_output_has_no_components() -> None:
    unavailable = "The process for the command is not responding or is otherwise unavailable\n"
    assert parse_software_authenticity(unavailable).components == []
    assert parse_software_authenticity("").components == []


@pytest.mark.parametrize(
    ("algorithm", "hash_name", "expected"),
    [
        ("MLDSA87", "SHA512", CnsaTier.COMPLIANT),
        ("LMS", "SHA256", CnsaTier.COMPLIANT),
        ("2048-bit RSA", "SHA512", CnsaTier.EXPOSED),
        ("3072-bit RSA", "SHA512", CnsaTier.LEGACY),
        ("3072-bit RSA", "SHA256", CnsaTier.EXPOSED),  # SHA-256 is not CNSA 2.0 for signing
        ("HMAC", "SHA512", CnsaTier.UNKNOWN),  # hardware anchor, not a public-key signature
        ("Ed25519", "SHA512", CnsaTier.UNKNOWN),  # not in the catalog
    ],
)
def test_each_signature_is_rated(algorithm: str, hash_name: str, expected: CnsaTier) -> None:
    rated = _rate_signature(_component("part", algorithm, hash_name), CNSA, default_catalog())
    assert rated.tier is expected
    assert rated.name == "part"
    assert rated.note  # every component says why it has its rating


def test_hash_that_lowers_an_rsa_rating_is_named() -> None:
    rated = _rate_signature(_component("part", "3072-bit RSA", "SHA256"), CNSA, default_catalog())
    assert rated.note is not None and "SHA-384" in rated.note


def test_software_rating_does_not_change_the_host_tiers() -> None:
    without = evaluate_matrix(_snapshot(boot=None))
    with_boot = evaluate_matrix(_snapshot(boot=parse_software_authenticity(CATALYST_9200CX)))
    assert with_boot.matrix.software_signing is not None
    assert with_boot.matrix.software_signing.tier is CnsaTier.EXPOSED
    assert with_boot.matrix.cnsa_approval is without.matrix.cnsa_approval
    for pillar, result in without.matrix.pillars.items():
        assert with_boot.matrix.pillars[pillar].tier is result.tier


def test_no_software_rating_without_signed_components() -> None:
    evaluation = evaluate_matrix(_snapshot(boot=None))
    assert evaluation.matrix.software_signing is None
    assert not [f for f in evaluation.findings if f.finding_code == SOFTWARE_SIGNATURE_CODE]


def test_article_components_are_compliant_except_the_hardware_anchor() -> None:
    evaluation = evaluate_matrix(_snapshot(boot=parse_software_authenticity(ARTICLE_SAMPLE)))
    signing = evaluation.matrix.software_signing
    assert signing is not None
    tiers = {a.name: a.tier for a in signing.assessments}
    assert tiers["SYSTEM IMAGE"] is CnsaTier.COMPLIANT
    assert tiers["ROMMON"] is CnsaTier.COMPLIANT
    assert tiers["Microloader"] is CnsaTier.UNKNOWN
    assert all(t is CnsaTier.COMPLIANT for n, t in tiers.items() if n.endswith(".pkg"))
    # Compliant software raises no software finding.
    assert not [f for f in evaluation.findings if f.finding_code == SOFTWARE_SIGNATURE_CODE]


def test_exposed_signature_becomes_a_platform_finding() -> None:
    evaluation = evaluate_matrix(_snapshot(boot=parse_software_authenticity(CATALYST_9200CX)))
    findings = [f for f in evaluation.findings if f.finding_code == SOFTWARE_SIGNATURE_CODE]
    assert len(findings) == 1
    finding = findings[0]
    assert finding.category is FindingCategory.PLATFORM
    assert finding.protocol == "image_signing"
    assert finding.pqc_status is PQCStatus.VULNERABLE
    assert finding.algorithm == "2048-bit RSA"
    assert finding.evidence is not None
    assert finding.evidence["component"] == "cat9k_lite-rpbase.26.02.01.SPA.pkg"
    assert "ML-DSA-87" in (finding.recommendation or "")


def test_legacy_signature_becomes_an_upgradable_finding() -> None:
    boot = parse_software_authenticity(CATALYST_9200CX.replace("2048-bit", "3072-bit"))
    evaluation = evaluate_matrix(_snapshot(boot=boot))
    [finding] = [f for f in evaluation.findings if f.finding_code == SOFTWARE_SIGNATURE_CODE]
    assert finding.pqc_status is PQCStatus.UPGRADABLE


def test_report_rows_carry_components_and_ratings() -> None:
    boot = parse_software_authenticity(ARTICLE_SAMPLE)
    evaluation = evaluate_matrix(_snapshot(boot=boot))
    scan_host = ScanHost(host=Host(address="192.0.2.10"))
    scan_host.snapshot = _snapshot(boot=boot).model_dump(mode="json")
    scan_host.matrix = evaluation.matrix.model_dump(mode="json")
    report = _report_host(scan_host)

    assert report.software_signing is not None
    assert report.software_signing.tier is CnsaTier.COMPLIANT
    rows = {row.name: row for row in report.signed_components}
    assert list(rows) == [c.name for c in boot.components]
    system = rows["SYSTEM IMAGE"]
    assert system.signature_algorithm == "MLDSA87"
    assert system.tier is CnsaTier.COMPLIANT
    assert rows["Microloader"].tier is CnsaTier.UNKNOWN


def test_report_without_signed_components_has_no_panel_data() -> None:
    scan_host = ScanHost(host=Host(address="192.0.2.11"))
    scan_host.snapshot = _snapshot(boot=None).model_dump(mode="json")
    scan_host.matrix = evaluate_matrix(_snapshot(boot=None)).matrix.model_dump(mode="json")
    report = _report_host(scan_host)
    assert report.signed_components == []
    assert report.software_signing is None
