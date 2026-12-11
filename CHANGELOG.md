# Changelog

All notable changes to netpqc are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may change behavior.

## [0.1.0] - 2026-12-11

First public release. A point-in-time scanner: it runs when you start it and reports what it
saw, with no agents or continuous monitoring. It is meant for field testing on real equipment
(see [Field testing](docs/field-testing.md)).

### Added

- Discovery methods: SSH and TLS probes (every group and cipher suite, from a raw handshake so
  weak servers can be read), IKEv2, NETCONF, RESTCONF, Redfish, SNMP detection, an LLDP/CDP
  crawl, Certificate Transparency lookups (off by default) and NetBox/Nautobot targets.
- Read-only CLI collectors for Cisco IOS/IOS-XE and for Linux (non-root: OS release, OpenSSH
  and OpenSSL package versions, listening TCP ports, Secure Boot state), each behind a fixed
  command allowlist.
- A risk matrix per endpoint rated against CNSA 2.0 or NIST PQC, with a support
  classification (supported and enforced, supported but not enforced, not supported),
  containment advice and per-host coverage.
- Per-host and per-range device logins, in the API, the dashboard and the CLI.
- Reports: web dashboard, self-contained HTML, JSON, CSV and a CycloneDX 1.6 CBOM, with
  probe transcripts as evidence.
- Login safeguards so a scan does not lock accounts out: one attempt per login (a key offers no
  password fallback), no retry of a refused login for 30 minutes, a stop after three refusals in
  a row, serialized first attempts and a cap on logins in flight
  (`NETPQC_AUTH_MAX_FAILURES`, `NETPQC_AUTH_FAILURE_HOLD`, `NETPQC_MAX_LOGINS`).
- A one-command launcher (`./netpqc`, `netpqc.cmd`) that creates its own virtual environment.

### Changed

- CNSA 2.0 grading counts AES-256 as compliant only in GCM mode, following the NSA's TLS 1.3
  and SSH profiles (IETF drafts). AES-256 in CBC or CTR is `transition`. NIST PQC is unchanged.
- Fleet figures (posture gauge, headline) count only identified hosts; hosts that returned no
  data are reported separately.

### Known limitations

- Little of this has run on real equipment. See the table in
  [Field testing](docs/field-testing.md#what-has-not-been-checked-on-hardware).
- The Windows launcher has not been run on Windows.
- Vendor rules other than Cisco and Linux are written from documentation.
- The login guard lives in the server process: a restart clears it, and two servers do not
  share it.
- SSH host keys are accepted without checking, as on lab gear.
