<h1 align="center"><img src="src/netpqc/ui/static/logo.png" alt="" width="48" height="48" align="absmiddle">&nbsp;netpqc</h1>

<p align="center">
  <strong>Post-quantum cryptography readiness scanner for network devices.</strong><br>
Finds what your devices accept today, rates it against CNSA 2.0 or NIST PQC, and tells you whether each gap needs a configuration change or an upgrade.
</p>

<p align="center">
  <img alt="Python 3.11 to 3.13" src="https://img.shields.io/badge/Python-3.11%E2%80%933.13-3776ab">
  <img alt="Device access: read-only" src="https://img.shields.io/badge/device%20access-read--only-22c55e">
  <img alt="Status: early development" src="https://img.shields.io/badge/status-early%20development-f59e0b">
  <img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-blue">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="docs/risk-matrix.md">Risk matrix</a> ·
  <a href="docs/security.md">Security</a> ·
  <a href="docs/field-testing.md">Field testing</a>
</p>

netpqc scans an address range or an inventory (NetBox, Nautobot), identifies each device, and
asks it which key exchanges, host keys, certificates and ciphers it accepts. Most of that needs
no credentials: it probes SSH, TLS and IKEv2 directly, and can add NETCONF/RESTCONF, Redfish
and SNMP. For Cisco IOS and IOS-XE it also reads the configuration with a read-only account.
Every endpoint is rated against **CNSA 2.0** or **NIST PQC** in a risk matrix, and findings
map to the NSA's post-quantum advisory (CSA PP-26-4956).

> **Important**
> Scan only equipment you own or have written permission to assess. netpqc sends
> allowlisted read-only commands and unauthenticated probes, but it still contacts every
> target you give it. Run it on localhost or an isolated lab network. Ratings describe what
> the probes could observe; they are not a compliance certification.
> Read [Security](docs/security.md) before your first scan.

> **Version 0.1: please test it.** Most of netpqc has been checked against recorded output,
> lab containers and fake sessions, and very little against real equipment. If you have gear
> to try it on, start with [Field testing](docs/field-testing.md): it covers a safe first
> scan, what has not been verified on hardware, and how to report back without leaking your
> network.

## What it does

- **Risk matrix per endpoint.** SSH key exchange, HTTPS key exchange, SSH host keys,
  certificate keys (including the CA certificates a server sends), IPsec/IKE key exchange,
  and an overall CNSA approval rating. Symmetric ciphers, MACs and management protocols can
  only lower that rating.
- **Supported, not enforced, versus not supported.** For each gap, netpqc says whether a
  compliant option is already accepted next to weaker ones (fix: configuration) or is missing
  (fix: upgrade or replace), with different remediation text for each.
- **Honest coverage.** Every host reports how deep the evidence goes: config-graded,
  rule-graded, wire-graded or not assessed. Hosts that did not answer fold into one line, and
  the fleet figures count only identified hosts.
- **Containment advice.** Hardware on the refresh list, or firmware with no post-quantum
  path, is flagged for isolation. Hosts that only need an upgrade are not.
- **Reports and evidence.** A web dashboard, a self-contained HTML report, JSON, CSV and a
  CycloneDX 1.6 CBOM. Each probe keeps a transcript of what it sent and what came back.

## How it works

```mermaid
flowchart LR
    A["Targets"] --> B["Identify"]
    B --> C["Probe and collect"]
    C --> D["Rate"]
    D --> E["Report"]
```

1. **Targets.** Addresses, CIDR ranges, DNS names, or devices pulled from NetBox or Nautobot.
2. **Identify.** Vendor and model from SNMP, SSH banners and TLS certificates.
3. **Probe and collect.** SSH, TLS (every group and cipher suite), IKEv2, NETCONF/RESTCONF,
   Redfish, an optional LLDP crawl, and read-only CLI collection (Cisco, and Linux with a non-root account).
4. **Rate.** The risk matrix, the support classification and the containment rules.
5. **Report.** Dashboard, HTML, JSON, CSV or CBOM.

## Requirements

| | |
|---|---|
| **Platform** | macOS or Linux. A Windows launcher exists but has not been run on Windows. |
| **Python** | 3.11, 3.12 or 3.13, or [uv](https://docs.astral.sh/uv/), which fetches one for you |
| **Network** | Internet access for the first install. Scans contact only your targets; Certificate Transparency lookups (crt.sh) are off unless you turn them on. The dashboard's **Settings > Updates** item contacts GitHub, only when you click it (`NETPQC_UPDATE_CHECK=off` removes it). |
| **Credentials** | None for the probes. A read-only account for Cisco CLI collection, a non-root account for Linux login, or a NETCONF/RESTCONF account on vendors that offer them. |

## Quick start

From a `git clone` or an unpacked zip:

```bash
git clone https://github.com/briansak/netpqc.git
cd netpqc
./netpqc            # Windows: netpqc.cmd
```

The first run creates `.venv` in this folder, installs netpqc and starts the dashboard with
your browser already signed in. Later runs start at once. To look around without touching a
device, put `NETPQC_USE_MOCK=true` in a `.env` file first: Cisco hosts then answer with canned
output.

```bash
./netpqc scan 192.0.2.1 192.0.2.0/30 -m ssh -m tls_probe --eval-standard CNSA_2_0
./netpqc report 1 --format html -o scan-1.html
./netpqc setup --extras snmp,postgres      # optional parts
```

Updating is `git pull` and `./netpqc`, or the dashboard's **Settings > Updates** (it checks for a newer release and, in a git clone, updates to it; then restart). Removing is deleting the folder.
Details and troubleshooting: [Installation](docs/install.md).

## Security model

- `netpqc serve` generates an API key for each run and signs your browser in through a URL
  fragment that is never sent to the server. `--no-auth` is allowed on loopback only.
- Device commands come from a fixed allowlist of `show` commands. Credentials are never
  written to the database, logs or API responses, and errors are redacted.
- IPAM tokens and device logins entered in the dashboard stay in the server's memory.
- Methods that reach beyond your targets are off by default or called out (`ct_logs` sends
  domain names to crt.sh; `ikev2` may be flagged by VPN gateways).

What each method sends, and how to run it safely: [Security](docs/security.md).

## Documentation

- [Installation](docs/install.md): the launcher, optional parts, updating, troubleshooting
- [Configuration](docs/configuration.md): environment variables, device credentials, throttling, SNMP
- [Discovery methods](docs/discovery.md): SSH, TLS, IKEv2, NETCONF, Redfish, LLDP, CT logs, IPAM
- [Vendor coverage](docs/vendors.md): what is known per vendor, rules and lab captures
- [Risk matrix](docs/risk-matrix.md): pillars, tiers, support classification, protocols read from configuration
- [NSA CSA PP-26-4956 alignment](docs/csa-alignment.md): threat vectors, actions, the CBOM
- [Server, API and database](docs/api.md): `netpqc serve`, endpoints, migrations
- [Dashboard and HTML report](docs/dashboard.md)
- [Command line](docs/cli.md)
- [Rules and severity](docs/rules.md): rule files and adding a vendor
- [Security](docs/security.md): authorized use and API authentication
- [Field testing](docs/field-testing.md): a safe first scan on real equipment, and how to report back
- [Development](docs/development.md): tests, checks, project layout

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Changes are listed in the
[changelog](CHANGELOG.md); report security problems as described in [SECURITY.md](SECURITY.md).
