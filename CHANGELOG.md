# Changelog

All notable changes to netpqc are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may change behavior.

## [Unreleased]

## [0.1.5] - 2026-12-15

### Changed

- The dashboard bar keeps the core actions as buttons (Environments, New Scan, Export). Connect
  IPAM, Updates and the API key moved into a **Settings** menu, which shows a dot when an update
  is available or a restart is needed.

### Added

- **Environments.** A group of scans of one network, reported as one picture. Each host's
  parts (platform, crypto, boot, probes, certificates, configuration) come from the newest
  scan that observed them, and the host is rated again with the current rules. Every part keeps
  the scan it came from and its age; nothing expires. A scan belongs to one environment (chosen
  when it is started, or moved later). The dashboard has an **Environments** button, an
  environment choice in New Scan, and an environment view with its member scans (add, remove,
  delete). Hosts in an environment are read-only: re-scan from a scan. New routes:
  `GET/POST /environments`, `GET/DELETE /environments/{id}`,
  `PUT/DELETE /environments/{id}/scans/{scan_id}` and `GET /environments/{id}/report`; `POST /scan`
  takes an optional `environment_id`. Migration `0006` adds the `environments` table and
  `scans.environment_id`.
- **Export for an environment**: CBOM JSON, CSV, standalone HTML and JSON from the environment's
  report (`GET /environments/{id}/report?format=...`), from the same Export menu as a scan.
- A **management screen** for each environment (name, description, its scans with Remove, and
  scans to Add, each list filterable), kept apart from the report. `PATCH /environments/{id}`
  renames or describes an environment.
- An optional **description** on each scan (New Scan, `description` on `POST /scan`,
  `PATCH /scans/{id}`), shown in the scan picker and the report, so scans can be told apart and
  grouped into an environment after the fact. Migration `0007` adds `scans.description`.

## [0.1.4] - 2026-12-15

### Added

- An **Updates** button in the dashboard. It shows the running version, checks GitHub for a
  newer release when you click **Check for updates**, and in a git checkout updates to it: a
  fast-forward to the release tag, limited to the tag the server's own check found, refused
  when the checkout has local commits or edits or a scan is running, and available only with an
  API key or `--no-auth`. The new code runs after a restart. Zip and package installs get the
  release notes and a download link. `NETPQC_UPDATE_CHECK` is `manual` (default), `auto`
  (also check on opening, at most daily) or `off`. New routes: `GET /update`,
  `POST /update/check` and `POST /update/apply`.

## [0.1.3] - 2026-12-14

### Changed

- Arista EOS SSH is rated for post-quantum key exchange from 4.37.0F: `mlkem768x25519-sha256`
  counts as ready, and the pre-standard `sntrup761x25519-sha512` as ready but not a CNSA 2.0
  algorithm. 0.1.2 said EOS had no post-quantum SSH key exchange. 4.37.0F is the first release
  whose manual lists it; an earlier release may also have it, which is not confirmed. The
  default key-exchange list is not documented.
- Arista EOS SSH rates four more classical names as upgradable rather than vulnerable:
  `curve25519-sha256@libssh.org`, `diffie-hellman-group14-sha1`,
  `diffie-hellman-group18-sha512` and `diffie-hellman-group-exchange-sha256`.
- PAN-OS 12.1 administrative SSH rates `diffie-hellman-group14-sha1` and
  `diffie-hellman-group14-sha384` as upgradable rather than vulnerable (from the 12.1
  admin-session table).
- The Fortinet HTTPS feature notes say there is no CLI setting for the groups and that ML-DSA-65
  server authentication is negotiated when the client supports it. The PAN-OS TLS feature notes
  spell out the service-profile steps and that PQC certificates cannot be selected. Text only;
  no rating changes.

### Documentation

- `docs/boot-verification-baseline.md` records the checked Juniper, PAN-OS, Arista and HPE Aruba
  facts, read-only command tables, and the claims that the vendors' own pages do not support.
  The Arista SSH claim in 0.1.2 is superseded.
- The vendor table in `docs/vendors.md` gives 4.37.0F as the first documented Arista SSH release.
- The HPE Aruba rules have a comment: on a legacy TPM 1.2 switch the device-identity certificate
  allows only TLS 1.2, so TLS 1.3 may be unavailable whatever the release. No rule changed.

## [0.1.2] - 2026-12-14

### Added

- Signatures on the running software, rated per component against CNSA 2.0: ML-DSA-87, LMS,
  RSA by size and hash, and HMAC (not rated). The host report has a "Software signatures" panel
  with one row per signed part. A part with an exposed or legacy signature adds a platform
  finding (`SOFTWARE_SIGNATURE_NOT_APPROVED`). These do not change the host's CNSA tiers.
- Rules for HPE Aruba: AOS-CX (SSH ML-KEM from 10.18) and ArubaOS 8 (post-quantum
  pre-shared keys for site-to-site IKEv2), each documented feature with its source. AOS-CX
  switches are now recognized from their SNMP enterprise number 47196 (before, only 14823,
  which the controllers use), and ArubaOS and AOS-CX system descriptions give the OS and
  release.
- Rules for Fortinet FortiWeb (TLS 1.3 ML-KEM groups and ML-DSA signatures from 8.0.3), as a
  platform of its own.
- The FortiOS IPsec feature now lists its CLI, the FIPS 203 groups (ML-KEM-512, -768, -1024) and
  the seven rounds of additional key exchange, from the FortiOS 8.0.3 IPsec guide.
- Vendor-documented post-quantum features for Cisco IOS XE (SSH and IKEv2 from 26.1, SD-WAN
  control-plane TLS from 26.2.1), all limited to Cisco 8000 Series Secure Routers.

### Changed

- A Fortinet host is graded with the FortiOS rules only when its system description says
  FortiGate, FortiWiFi or FortiOS. Before, any description starting with "Forti" was taken for
  FortiOS, so a FortiWeb, FortiSwitch or FortiManager was given the FortiGate rules. FortiWeb now has
  its own rules; the others have none, and the report says so. The FortiGate version object is no
  longer asked of other Fortinet products.
- `show software authenticity running` is parsed block by block. Before, only the first signed
  block was kept; the system image, ROMMON and Microloader signatures were lost.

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
