"""Device collectors.

Import each vendor module here so it registers itself with the registry in
``base.py``.
"""

from netpqc.collectors.base import (
    BaseCollector,
    BootIntegrity,
    CollectorAuthenticationError,
    CollectorCommandError,
    CollectorConnectionError,
    CollectorError,
    CryptoConfig,
    DeviceCredentials,
    PlatformInfo,
    get_collector_class,
    registered_vendors,
)
from netpqc.collectors.cisco import CiscoCollector  # noqa: F401  (registers "cisco")
from netpqc.collectors.linux import LinuxCollector  # noqa: F401  (registers "linux")

__all__ = [
    "BaseCollector",
    "BootIntegrity",
    "CiscoCollector",
    "LinuxCollector",
    "CollectorAuthenticationError",
    "CollectorCommandError",
    "CollectorConnectionError",
    "CollectorError",
    "CryptoConfig",
    "DeviceCredentials",
    "PlatformInfo",
    "get_collector_class",
    "registered_vendors",
]
