"""Command line interface: ``netpqc scan``, ``netpqc report`` and ``netpqc serve``.

``scan`` runs a scan in the foreground with the same request, discovery and
evaluation as POST /scan, stores it in the configured database
(NETPQC_DATABASE_URL) and prints the report. ``report`` prints the report of a
stored scan (GET /scans/{id}/report). ``serve`` starts the API and dashboard and
opens the browser signed in (see ``netpqc.launcher``).

    netpqc serve
    netpqc serve --no-auth     # no API key; loopback only
    netpqc scan 10.0.0.1 10.0.0.0/30 -m ssh -m tls_probe --eval-standard CNSA_2_0
    netpqc scan --request scan.json --format csv -o report.csv
    netpqc scan --netbox-site dc1 --netbox-role router,firewall,switch --dry-run
    netpqc report 42 --format cbom -o scan-42.cdx.json
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from pydantic import ValidationError

from netpqc import __version__
from netpqc.api.report import build_report, report_to_csv
from netpqc.api.schemas import IpamSyncRequest, IpamSyncResponse, ScanRequest, ScanSummary
from netpqc.api.service import (
    ScanNotFoundError,
    load_scan,
    record_ipam_scan,
    record_scan,
    summary_fields,
    sync_ipam,
)
from netpqc.db.models import EvalStandard, Scan, ScanStatus
from netpqc.db.session import init_db, new_session
from netpqc.discovery.ipam import (
    IPAM_KINDS,
    IpamError,
    IpamKind,
    IpamSource,
    ipam_client_from_env,
)
from netpqc.discovery.methods import DISCOVERY_METHODS
from netpqc.launcher import DEFAULT_HOST, DEFAULT_PORT, serve
from netpqc.reports import build_cbom, render_report_html
from netpqc.rules import RulesLoader
from netpqc.runner import SnapshotSource, run_scan

AUTHORIZED_USE_WARNING = (
    "WARNING: scan only devices you are authorized to assess, with read-only credentials. "
    "Probes, NETCONF/RESTCONF and LLDP crawls contact every listed (and crawled) host; "
    "--netbox-* filters scan every matching IPAM device."
)
IpamFactory = Callable[[IpamKind | None], IpamSource | None]
_IPAM_FILTERS = ("site", "tenant", "role", "platform", "tag")
REPORT_FORMATS = ("json", "csv", "cbom", "html")
_FORMAT_HELP = (
    "json report, csv (one row per finding), cbom (CycloneDX 1.6 CBOM) "
    "or html (self-contained interactive report)"
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netpqc", description="PQC readiness scanner")
    parser.add_argument("--version", action="version", version=f"netpqc {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser(
        "scan",
        help="scan targets and print the report",
        description=f"Scan targets and print the report. {AUTHORIZED_USE_WARNING}",
    )
    scan.add_argument("targets", nargs="*", help="IP addresses, CIDR ranges or DNS names")
    scan.add_argument(
        "--request", type=Path, help="JSON file with a POST /scan body (merged with the options)"
    )
    scan.add_argument(
        "-m",
        "--method",
        dest="methods",
        action="append",
        choices=DISCOVERY_METHODS,
        help="discovery method; repeat for several (default: ssh)",
    )
    scan.add_argument("--lldp-max-depth", type=int, help="hops an LLDP crawl may go (1-3)")
    scan.add_argument(
        "--crawl-allowlist", action="append", default=[], metavar="CIDR",
        help="network an LLDP crawl may enter; repeat for several",
    )  # fmt: skip
    scan.add_argument("--eval-standard", choices=[s.value for s in EvalStandard])
    scan.add_argument(
        "--vendor-hint", action="append", default=[], metavar="TARGET=VENDOR",
        help="vendor for an IP or CIDR, e.g. 10.0.0.0/24=cisco",
    )  # fmt: skip
    scan.add_argument("--format", choices=REPORT_FORMATS, default="json", help=_FORMAT_HELP)
    scan.add_argument("-o", "--output", type=Path, help="write the report here, not stdout")
    ipam = scan.add_argument_group(
        "IPAM targets",
        "Scan NetBox / Nautobot devices instead of listed targets (NETPQC_NETBOX_URL and "
        "NETPQC_NETBOX_TOKEN, or NETPQC_NAUTOBOT_*). Values are comma-separated or repeated.",
    )
    for name in _IPAM_FILTERS:
        ipam.add_argument(
            f"--netbox-{name}", action="append", default=[], metavar=name.upper(),
            help=f"device {name} slug(s)",
        )  # fmt: skip
    ipam.add_argument("--ipam-source", choices=IPAM_KINDS, help="default: whichever is configured")
    ipam.add_argument(
        "--no-auto-methods", action="store_true",
        help="do not add ikev2 for firewall/VPN roles or use redfish for BMC/OOB targets",
    )  # fmt: skip
    ipam.add_argument("--prefer-oob", action="store_true", help="scan OOB IPs, not primary IPs")
    ipam.add_argument(
        "--include-oob", action="store_true", help="also scan each device's OOB IP (redfish)"
    )
    ipam.add_argument(
        "--dry-run", action="store_true", help="print the staged targets as JSON, do not scan"
    )
    report = commands.add_parser(
        "report",
        help="print the report of a stored scan",
        description="Print the report of a scan stored in NETPQC_DATABASE_URL.",
    )
    report.add_argument("scan_id", type=int)
    report.add_argument("--format", choices=REPORT_FORMATS, default="json", help=_FORMAT_HELP)
    report.add_argument("-o", "--output", type=Path, help="write the report here, not stdout")
    serve = commands.add_parser(
        "serve",
        help="start the API and dashboard and open the browser signed in",
        description=(
            "Start the API and web dashboard. Without NETPQC_API_KEYS a random API key is "
            "generated for this run and the browser opens already signed in: the key travels "
            "in the URL fragment, which is never sent to the server."
        ),
    )
    serve.add_argument("--host", default=DEFAULT_HOST, help=f"default: {DEFAULT_HOST}")
    serve.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"default: {DEFAULT_PORT}")
    serve.add_argument(
        "--no-browser", action="store_true", help="print the sign-in link, do not open it"
    )
    serve.add_argument(
        "--no-auth",
        action="store_true",
        help=(
            "run without an API key; only allowed on a loopback --host, and the app then "
            "refuses non-loopback Host headers and cross-origin requests"
        ),
    )
    return parser


def _request(args: argparse.Namespace) -> dict[str, object]:
    body: dict[str, object] = {}
    if args.request:
        loaded = json.loads(args.request.read_text())
        if not isinstance(loaded, dict):
            raise ValueError("--request must contain a JSON object")
        body.update(loaded)
    targets = body.get("targets") or []
    hints = body.get("vendor_hints") or {}
    if not isinstance(targets, list) or not isinstance(hints, dict):
        raise ValueError("targets must be a list and vendor_hints an object")
    if args.targets:
        body["targets"] = [*targets, *args.targets]
    if args.methods:
        body["discovery_methods"] = args.methods
    if args.lldp_max_depth is not None:
        body["lldp_max_depth"] = args.lldp_max_depth
    if args.crawl_allowlist:
        body["crawl_allowlist"] = args.crawl_allowlist
    if args.eval_standard:
        body["eval_standard"] = args.eval_standard
    for item in args.vendor_hint:
        target, sep, vendor = item.partition("=")
        if not sep:
            raise ValueError(f"--vendor-hint must be TARGET=VENDOR, got {item!r}")
        hints[target] = vendor
    if hints:
        body["vendor_hints"] = hints
    return body


def _ipam_request(args: argparse.Namespace) -> IpamSyncRequest | None:
    """The IPAM sync for --netbox-* filters, or None without any."""
    filters = {
        name: [v.strip() for item in getattr(args, f"netbox_{name}") for v in item.split(",")]
        for name in _IPAM_FILTERS
    }
    filters = {name: [v for v in values if v] for name, values in filters.items()}
    if not any(filters.values()):
        if args.dry_run:
            raise ValueError("--dry-run needs --netbox-* filters")
        return None
    if args.targets or args.request or args.vendor_hint or args.crawl_allowlist:
        raise ValueError("--netbox-* filters cannot be combined with targets, --request or hints")
    return IpamSyncRequest.model_validate(
        {
            **filters,
            "source": args.ipam_source,
            "auto_methods": not args.no_auto_methods,
            "prefer_oob": args.prefer_oob,
            "include_oob_targets": args.include_oob,
            "discovery_methods": args.methods,
            "eval_standard": args.eval_standard,
            "dry_run": args.dry_run,
        }
    )


def _invalid(exc: Exception) -> int:
    if isinstance(exc, ValidationError):
        for error in exc.errors():
            location = ".".join(str(part) for part in error["loc"])
            print(f"invalid request: {location}: {error['msg']}", file=sys.stderr)
    else:
        print(f"invalid request: {exc}", file=sys.stderr)
    return 2


def scan_command(
    args: argparse.Namespace,
    source: SnapshotSource | None = None,
    ipam_factory: IpamFactory | None = None,
) -> int:
    try:
        ipam_body = _ipam_request(args)
        body = None if ipam_body else ScanRequest.model_validate(_request(args))
    except (ValueError, OSError) as exc:
        return _invalid(exc)

    sync: IpamSyncResponse | None = None
    if ipam_body is not None:
        try:
            client = (ipam_factory or ipam_client_from_env)(ipam_body.source)
        except ValueError as exc:
            return _invalid(exc)
        if client is None:
            print("invalid request: no IPAM configured (NETPQC_NETBOX_URL)", file=sys.stderr)
            return 2
        try:
            sync = sync_ipam(client, ipam_body)
        except IpamError as exc:
            print(f"IPAM error: {exc}", file=sys.stderr)
            return 1
        for skipped in sync.skipped:
            print(f"IPAM: skipped {skipped.device}: {skipped.reason}", file=sys.stderr)
        if ipam_body.dry_run:
            sys.stdout.write(sync.model_dump_json(indent=2) + "\n")
            return 0
        if not sync.targets:
            print("IPAM: no device with a usable address matched", file=sys.stderr)
            return 1
        print(f"IPAM: {len(sync.targets)} targets from {sync.source}", file=sys.stderr)

    print(AUTHORIZED_USE_WARNING, file=sys.stderr)
    init_db()
    registry = RulesLoader().load_all()
    with new_session() as db:
        if ipam_body is not None and sync is not None:
            scan_id = record_ipam_scan(db, ipam_body, sync).id
        else:
            assert body is not None
            scan_id = record_scan(db, body).id
    run_scan(scan_id, session_factory=new_session, registry=registry, source=source)

    with new_session() as db:
        scan = load_scan(db, scan_id)
        text = _render(scan, args.format)
        completed = scan.status is ScanStatus.COMPLETED
    _write(text, args.output, scan_id)
    return 0 if completed else 1


def _render(scan: Scan, report_format: str) -> str:
    if report_format == "cbom":
        return json.dumps(build_cbom(scan), indent=2) + "\n"
    report = build_report(scan, ScanSummary.model_validate(summary_fields(scan)))
    if report_format == "csv":
        return report_to_csv(report)
    if report_format == "html":
        return render_report_html(report).html
    return report.model_dump_json(indent=2) + "\n"


def _write(text: str, output: Path | None, scan_id: int) -> None:
    if output:
        output.write_text(text)
        print(f"Scan {scan_id}: report written to {output}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def report_command(args: argparse.Namespace) -> int:
    """Print the report of a stored scan; nothing is contacted."""
    init_db()
    with new_session() as db:
        try:
            scan = load_scan(db, args.scan_id)
        except ScanNotFoundError:
            print(f"scan {args.scan_id} not found", file=sys.stderr)
            return 1
        text = _render(scan, args.format)
    _write(text, args.output, args.scan_id)
    return 0


def main(
    argv: Sequence[str] | None = None,
    source: SnapshotSource | None = None,
    ipam_factory: IpamFactory | None = None,
) -> int:
    args = _parser().parse_args(argv)
    if args.command == "scan":
        return scan_command(args, source, ipam_factory)
    if args.command == "report":
        return report_command(args)
    if args.command == "serve":
        return serve(args.host, args.port, open_browser=not args.no_browser, no_auth=args.no_auth)
    return 2  # pragma: no cover - argparse rejects unknown commands


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
