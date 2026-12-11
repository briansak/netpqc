"""Loads and validates rules files.

Each ``<vendor>.yaml`` is validated against the ``Ruleset`` model. The file
name (without extension) is the vendor key and must match
``PlatformInfo.vendor``. ``load_all`` loads every file in the rules directory
and is meant to be called once at application startup, so a bad file stops the
app from starting instead of failing during a scan.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from importlib import resources
from pathlib import Path

import yaml
from pydantic import ValidationError

from netpqc.collectors.base import PlatformInfo
from netpqc.rules.models import SUPPORTED_SCHEMA_VERSIONS, PlatformRules, Ruleset

# Vendor names become file names, so keep them simple to rule out path traversal.
_VENDOR_NAME = re.compile(r"[a-z][a-z0-9_]*")


class RulesError(Exception):
    """A rules file is missing, malformed, or uses an unsupported schema."""


class RulesRegistry:
    """All loaded rulesets, keyed by vendor."""

    def __init__(self, rulesets: dict[str, Ruleset]) -> None:
        self.rulesets = rulesets

    @property
    def vendors(self) -> list[str]:
        return sorted(self.rulesets)

    def select_platform(self, info: PlatformInfo) -> PlatformRules | None:
        """Find the platform entry for a device, or None if no rules match."""
        ruleset = self.rulesets.get(info.vendor.lower())
        return ruleset.select_platform(info) if ruleset else None


class RulesLoader:
    """Reads ``*.yaml`` from a directory, or from the packaged rules by default."""

    def __init__(self, rules_dir: Path | None = None) -> None:
        self._rules_dir = rules_dir

    def load_all(self) -> RulesRegistry:
        """Load and validate every rules file.

        Raises:
            RulesError: if any file is invalid, no files exist, or the same
                ``os_family`` appears in more than one file.
        """
        vendors = sorted(self._list_vendors())
        if not vendors:
            raise RulesError("No rules files (*.yaml) found")

        rulesets: dict[str, Ruleset] = {}
        owner: dict[str, str] = {}  # os_family -> file that defined it
        for vendor in vendors:
            ruleset = self.load(vendor)
            for platform in ruleset.platforms:
                if platform.os_family in owner:
                    raise RulesError(
                        f"os_family {platform.os_family!r} is defined in both "
                        f"{owner[platform.os_family]}.yaml and {vendor}.yaml; it must be unique"
                    )
                owner[platform.os_family] = vendor
            rulesets[vendor] = ruleset
        return RulesRegistry(rulesets)

    def load(self, vendor: str) -> Ruleset:
        """Load, version-check, and validate the rules for one vendor.

        Raises:
            RulesError: for any problem with the file.
        """
        if not _VENDOR_NAME.fullmatch(vendor):
            raise RulesError(f"Invalid vendor name: {vendor!r}")

        raw = self._read(vendor)
        try:
            data = yaml.safe_load(raw)
        except yaml.YAMLError as exc:
            raise RulesError(f"{vendor}.yaml is not valid YAML: {exc}") from exc

        if not isinstance(data, dict):
            raise RulesError(f"{vendor}.yaml must contain a mapping at the top level")

        # Check the version first so a newer file gives a clear error rather than
        # a confusing wall of field errors.
        version = data.get("schema_version")
        if version not in SUPPORTED_SCHEMA_VERSIONS:
            supported = sorted(SUPPORTED_SCHEMA_VERSIONS)
            raise RulesError(
                f"{vendor}.yaml has unsupported schema_version {version!r} (supported: {supported})"
            )

        try:
            return Ruleset.model_validate(data)
        except ValidationError as exc:
            raise RulesError(f"{vendor}.yaml failed validation:\n{exc}") from exc

    # -- file access -------------------------------------------------------

    def _list_vendors(self) -> Iterator[str]:
        """Yield the stem of every *.yaml file; reject names that are not valid vendors."""
        if self._rules_dir is not None:
            names = [p.name for p in self._rules_dir.glob("*.yaml")]
        else:
            names = [
                entry.name
                for entry in resources.files("netpqc.rules").iterdir()
                if entry.name.endswith(".yaml")
            ]
        for name in names:
            stem = name.removesuffix(".yaml")
            if not _VENDOR_NAME.fullmatch(stem):
                raise RulesError(
                    f"Rules file {name!r} has an invalid name; use lowercase letters, "
                    "digits and underscores, starting with a letter"
                )
            yield stem

    def _read(self, vendor: str) -> str:
        filename = f"{vendor}.yaml"
        try:
            if self._rules_dir is not None:
                return (self._rules_dir / filename).read_text(encoding="utf-8")
            return resources.files("netpqc.rules").joinpath(filename).read_text(encoding="utf-8")
        except FileNotFoundError:
            raise RulesError(f"No rules file found for vendor {vendor!r}") from None
