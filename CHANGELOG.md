# Changelog

All notable changes to netpqc are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may change behavior.

## [0.1.1] - 2026-12-11

Found by running against two Cisco Catalyst switches (a virtual and a physical one) and
corrected where the device disagreed with the collector.

### Added

- A finding for certificate chains with an ECDSA P-256 CA key, which Chrome plans to stop
  trusting from 2027-03-15 (`CHROME_P256_CA_DISTRUST`). It says when the evidence is certain
  (a P-256 CA was sent) or probable (the issuing CA was not sent but the leaf is signed with
  ECDSA/SHA-256). It always notes that private PKIs are not affected, adds no tier effect of its
  own, and adds a line to the report headline. The date and sources are catalog data
  (`trust_notices`).
- Cisco trust anchor and Secure Boot checks, from `show platform hardware authentication status`
  and `show platform integrity` (both added to the read-only allowlist). Hardware authentication
  that passes is read as a trust anchor; Secure Boot is read as present when that passes and the
  platform reports boot measurements. Other combinations stay unknown.

### Changed

- NETCONF and RESTCONF also read `openconfig-platform`, so a device that implements no
  `ietf-system` still reports its model, serial number, OS name and version. A Cisco
  software-version banner is split into "IOS-XE" and the version.
- NETCONF and RESTCONF no longer request all of `openconfig-system:system` or
  `ietf-system:system`, which carry local accounts with password hashes and the process table.
  They ask for the host name only, and replies are faster.
- A Cisco device that reports `show software authenticity running` as unavailable is noted as
  such, instead of as an unknown signature.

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
