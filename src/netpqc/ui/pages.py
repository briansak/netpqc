"""The NetPQC dashboard page: a data-free shell (scan data is fetched with the API key)."""

from __future__ import annotations

from dataclasses import dataclass

from netpqc.db.models import EvalStandard
from netpqc.discovery.ipam import IPAM_KINDS
from netpqc.ui.templating import render

AUTHORIZED_USE_WARNING = (
    "Scan only devices you are authorized to assess, with read-only credentials. "
    "Probes, NETCONF/RESTCONF and LLDP crawls contact every listed (and crawled) host; "
    "pulling hosts from an IPAM adds every matching device to the scan."
)


@dataclass(frozen=True)
class MethodOption:
    key: str
    label: str
    methods: tuple[str, ...]  # discovery methods sent to POST /scan
    hint: str
    checked: bool = False

    @property
    def value(self) -> str:
        return ",".join(self.methods)


# Primary methods first; "model_driven" is NETCONF plus RESTCONF.
METHOD_OPTIONS = [
    MethodOption("tls_probe", "TLS probe", ("tls_probe",), "credential-less handshakes", True),
    MethodOption("ssh_probe", "SSH probe", ("ssh_probe",), "KEXINIT and host keys, no login", True),
    MethodOption(
        "ssh",
        "Authenticated SSH",
        ("ssh",),
        "log in with a password or SSH key, read-only show commands",
    ),  # fmt: skip
    MethodOption(
        "snmp",
        "Authenticated SNMP",
        ("snmp",),
        "v2c community or v3 login: sysDescr and neighbor tables",
    ),  # fmt: skip
    MethodOption("ikev2", "IKEv2 probe", ("ikev2",), "IKE_SA_INIT on UDP 500/4500"),
    MethodOption("redfish", "Redfish", ("redfish",), "BMC read-only API"),
    MethodOption(
        "model_driven",
        "Model-driven",
        ("netconf", "restconf"),
        "NETCONF / RESTCONF, read-only credentials",
    ),  # fmt: skip
    MethodOption("lldp_crawl", "LLDP crawl", ("lldp_crawl",), "scan allowlisted neighbors"),
]
MORE_METHOD_OPTIONS = [
    MethodOption("ct_logs", "CT logs", ("ct_logs",), "crt.sh lookup (third party)"),
]
IPAM_FILTERS = [
    ("site", "Site"),
    ("role", "Device role"),
    ("tag", "Tag"),
    ("tenant", "Tenant"),
    ("platform", "Platform"),
]
STANDARD_LABELS = {"CNSA_2_0": "CNSA 2.0", "NIST_PQC": "NIST PQC"}


def render_dashboard(scan_id: int | None = None) -> str:
    return render(
        "dashboard.html",
        scan_id=scan_id,
        warning=AUTHORIZED_USE_WARNING,
        methods=METHOD_OPTIONS,
        more_methods=MORE_METHOD_OPTIONS,
        standards=[(s.value, STANDARD_LABELS.get(s.value, s.value)) for s in EvalStandard],
        ipam_kinds=[(k, "NetBox" if k == "netbox" else k.capitalize()) for k in IPAM_KINDS],
        ipam_filters=IPAM_FILTERS,
    )
