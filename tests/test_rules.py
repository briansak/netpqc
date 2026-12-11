from pathlib import Path

import pytest

from netpqc.collectors.base import PlatformInfo
from netpqc.rules import RulesError, RulesLoader
from netpqc.rules.versions import version_at_least


def _info(
    os_name: str | None, version: str | None, model: str | None = "C9300-48P"
) -> PlatformInfo:
    return PlatformInfo(vendor="cisco", os_name=os_name, os_version=version, model=model)


def _write(tmp_path: Path, text: str) -> RulesLoader:
    (tmp_path / "test.yaml").write_text(text)
    return RulesLoader(tmp_path)


MINIMAL = """\
schema_version: 1
platforms:
  - name: X
    os_family: x
    match: {os_regex: "IOS"}
"""


def test_packaged_cisco_rules_load() -> None:
    rules = RulesLoader().load("cisco")
    assert [p.os_family for p in rules.platforms] == ["iosxe", "ios"]
    assert rules.defaults.score_weights.transport == 0.6
    iosxe = rules.platforms[0]
    assert "mlkem768x25519-sha256" in iosxe.transport.ssh.kex_ready
    assert iosxe.platform.min_version_for_pqc == "17.12.01"
    # Fields omitted by the classic IOS entry fall back to defaults.
    classic = rules.platforms[1]
    assert classic.platform.min_version_for_pqc is None
    assert classic.transport.ssh.min_key_bits is None
    assert classic.platform.trust_anchor_required is False


def test_select_platform() -> None:
    rules = RulesLoader().load("cisco")

    xe = rules.select_platform(_info("IOS-XE", "17.03.04"))
    assert xe is not None and xe.os_family == "iosxe"

    classic = rules.select_platform(_info("IOS", "15.2(4)E10"))
    assert classic is not None and classic.os_family == "ios"

    # An unknown version cannot be ruled out, so it matches (gates report "unknown").
    unknown_version = rules.select_platform(_info("IOS-XE", None))
    assert unknown_version is not None and unknown_version.os_family == "iosxe"

    # Below version_min, or unknown OS: no rules apply.
    assert rules.select_platform(_info("IOS-XE", "3.16.0")) is None
    assert rules.select_platform(_info("IOS", "15.2(4)E10", model="WS-C2960X-48FPD-L")) is not None
    assert rules.select_platform(_info(None, "17.3.4")) is None
    assert rules.select_platform(_info("Junos", "21.4")) is None


def test_rejects_unknown_schema_version(tmp_path: Path) -> None:
    loader = _write(tmp_path, MINIMAL.replace("schema_version: 1", "schema_version: 2"))
    with pytest.raises(RulesError, match="unsupported schema_version"):
        loader.load("test")


def test_rejects_missing_schema_version(tmp_path: Path) -> None:
    with pytest.raises(RulesError, match="unsupported schema_version"):
        _write(tmp_path, MINIMAL.replace("schema_version: 1\n", "")).load("test")


def test_rejects_unknown_keys(tmp_path: Path) -> None:
    text = MINIMAL + "    transport: {ssh: {kex_redy: []}}\n"
    with pytest.raises(RulesError, match="kex_redy"):
        _write(tmp_path, text).load("test")


def test_rejects_bad_regex_and_weights_and_duplicates(tmp_path: Path) -> None:
    with pytest.raises(RulesError, match="invalid regex"):
        _write(tmp_path, MINIMAL.replace('"IOS"', '"IOS("')).load("test")

    weights = "defaults:\n  score_weights: {transport: 0.5, platform: 0.4}\n"
    with pytest.raises(RulesError, match="sum to 1.0"):
        _write(tmp_path, MINIMAL + weights).load("test")

    duplicate = MINIMAL + "  - name: Y\n    os_family: x\n    match: {os_regex: 'Z'}\n"
    with pytest.raises(RulesError, match="duplicate os_family"):
        _write(tmp_path, duplicate).load("test")


def test_rejects_bad_vendor_names_and_missing_files(tmp_path: Path) -> None:
    loader = RulesLoader(tmp_path)
    for name in ["../cisco", "Cisco", "a/b", ""]:
        with pytest.raises(RulesError, match="Invalid vendor name"):
            loader.load(name)
    with pytest.raises(RulesError, match="No rules file"):
        loader.load("nonexistent")


def test_version_comparison() -> None:
    assert version_at_least("17.03.04", "16.0.0") is True
    assert version_at_least("17.3", "17.3.0") is True  # padded
    assert version_at_least("17.12.01", "17.15.01") is False
    assert version_at_least("15.2(4)E10", "15.9.03") is False
    assert version_at_least(None, "1.0") is None
    assert version_at_least("unknown", "1.0") is None


def test_load_all_packaged_rules() -> None:
    registry = RulesLoader().load_all()
    assert "cisco" in registry.vendors
    xe = registry.select_platform(_info("IOS-XE", "17.03.04"))
    assert xe is not None and xe.os_family == "iosxe"
    # Unknown vendor: no ruleset, so no match.
    other = PlatformInfo(vendor="hpe", os_name="Comware", os_version="21.4")
    assert registry.select_platform(other) is None


def test_load_all_rejects_duplicate_os_family_across_files(tmp_path: Path) -> None:
    (tmp_path / "a.yaml").write_text(MINIMAL)
    (tmp_path / "b.yaml").write_text(MINIMAL)  # same os_family "x"
    with pytest.raises(RulesError, match="must be unique"):
        RulesLoader(tmp_path).load_all()


def test_load_all_validates_every_file_and_requires_files(tmp_path: Path) -> None:
    with pytest.raises(RulesError, match="No rules files"):
        RulesLoader(tmp_path).load_all()

    (tmp_path / "good.yaml").write_text(MINIMAL)
    (tmp_path / "bad.yaml").write_text("schema_version: 1\nplatforms: []\n")
    with pytest.raises(RulesError, match="bad.yaml"):
        RulesLoader(tmp_path).load_all()


def test_load_all_rejects_badly_named_file(tmp_path: Path) -> None:
    (tmp_path / "Bad Name.yaml").write_text(MINIMAL)
    with pytest.raises(RulesError, match="invalid name"):
        RulesLoader(tmp_path).load_all()


def test_os_regex_is_required(tmp_path: Path) -> None:
    text = MINIMAL.replace('{os_regex: "IOS"}', "{model_regex: '.*'}")
    with pytest.raises(RulesError, match="os_regex"):
        _write(tmp_path, text).load("test")
