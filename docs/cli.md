# Command line

## Command line

`netpqc serve [--host H] [--port P] [--no-browser] [--no-auth]` starts the API and
dashboard (see [Server and API](api.md#run-the-api); `--no-auth` is loopback-only).

`netpqc scan` runs a scan in the foreground with the same request model,
discovery and evaluation as `POST /scan`, stores it in `NETPQC_DATABASE_URL`, and
prints the report (JSON by default). It exits 0 when the scan completed, 1 when
it failed, and 2 for an invalid request.

```
netpqc scan 192.0.2.1 192.0.2.0/30 -m ssh -m tls_probe --eval-standard CNSA_2_0
netpqc scan --vendor-hint 192.0.2.0/24=cisco --format csv -o report.csv 192.0.2.0/24
netpqc scan --request scan.json          # a POST /scan body; options are merged in
netpqc scan --netbox-site dc1 --netbox-role router,firewall,switch --dry-run
netpqc scan --netbox-site dc1 --netbox-tag pqc-wave1 -m ssh -m tls_probe --eval-standard CNSA_2_0
netpqc scan 192.0.2.1 -m tls_probe --eval-standard CNSA_2_0 --format cbom -o scan.cdx.json
netpqc report 42 --format cbom -o scan-42.cdx.json   # a stored scan; contacts nothing
netpqc report 42 --format html -o scan-42.html       # interactive single-file report
```

`--format` is `json`, `csv`, `cbom` or `html` for both commands. `netpqc report` exits
1 if the scan does not exist.

`--netbox-site`, `--netbox-tenant`, `--netbox-role`, `--netbox-platform` and
`--netbox-tag` take comma-separated values and can be repeated; they cannot be
combined with listed targets. `--ipam-source nautobot` picks Nautobot when both
are configured, `--no-auto-methods` keeps only the `-m` methods, `--prefer-oob`
/ `--include-oob` scan OOB addresses, and `--dry-run` prints the staged
targets without scanning.

## Try the Cisco collector without a device

```python
from netpqc.collectors import CiscoCollector, DeviceCredentials

creds = DeviceCredentials(username="admin", password="x")
with CiscoCollector("192.0.2.1", creds, mock=True) as collector:
    print(collector.get_platform_info())
    print(collector.get_crypto_config())
    print(collector.get_boot_integrity())
```

Drop `mock=True` to connect to a real device over SSH with Netmiko.
