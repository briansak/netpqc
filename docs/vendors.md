# Vendor coverage

The algorithm grading (what ML-KEM, X25519 or RSA-2048 count as), the probes and the
risk matrix work for any vendor. What differs is how much else netpqc knows about a
device, so every host reports a coverage level:

| Level | Evidence behind the verdict |
| --- | --- |
| Config-graded | A login (CLI, NETCONF or RESTCONF) read the device's own configuration |
| Rule-graded | The vendor's rules matched (firmware floors, hardware-refresh models, vendor remediation), without a login |
| Wire-graded | Only what the host answers to anyone on the network (SSH, TLS, IKE probes) |
| Not assessed | Nothing was collected, or collection failed |

The level is the deepest one reached, and each host lists its gaps (for example "No rules
for vendor 'juniper'"). The report shows a chip for hosts below config-graded, a coverage
table per vendor, and the gaps in each host's drill-down. The same data is in the JSON
report (`hosts[].coverage`, `summary.coverage`, `summary.coverage_by_vendor`), the CSV
(`coverage` column) and the CBOM (`coverage` and `vendor_source` properties).

What exists per vendor (`rules/<vendor>.yaml`, `collectors/<vendor>.py`). The **Login
collector** column is the CLI collector only. NETCONF and RESTCONF do not need one, and are
covered in [Which vendors can be logged into](discovery.md#which-vendors-can-be-logged-into).
Cisco is the most developed vendor. The other vendors' rules are written from vendor
documentation and have not been checked on hardware yet (see [Field testing](field-testing.md)). The Linux login collector is tested
with recorded command output, a fake session and a local SSH server that counts login attempts.
It has run against one live host (a ZimaOS home server, non-root account) and nowhere else.

A Linux login reads the distribution, the OpenSSH and OpenSSL package versions, the listening
TCP ports and the Secure Boot state, using a fixed list of read-only commands. The OpenSSH
version is then graded as usual. `sshd` configuration needs root, so it is not read: the SSH
probe shows the algorithms the server offers.

| Vendor | Identified by | Rules | Login collector |
| --- | --- | --- | --- |
| `cisco` | sysObjectID, sysDescr, SSH banner, TLS certificate | yes | yes |
| `juniper` | sysObjectID, sysDescr, TLS certificate | yes | no |
| `arista` | sysObjectID, sysDescr, TLS certificate | yes | no |
| `paloalto` | sysObjectID, sysDescr, TLS certificate | yes | no |
| `fortinet` | sysObjectID, sysDescr, SSH banner, TLS certificate | yes | no |
| `aruba` | sysObjectID (14823 and AOS-CX's 47196), sysDescr | yes | no |
| `linux` | sysDescr, Debian or Ubuntu SSH banner | yes | yes |

Other makers (HPE Comware, Dell, Extreme, F5, Check Point, Huawei, Nokia) are named from
sysObjectID only, so reports say what they are, but nothing else is known about them.
Without rules or a collector, a host is graded from the wire; NETCONF and RESTCONF can
still read its configuration where the device offers standard YANG models.

How the vendor is identified, strongest first. The result is recorded as
`sources["vendor"]` with the signal (`hint`, `snmp_sysobjectid`, `snmp_sysdescr`,
`ssh_banner`, `tls_cert`, or `ssh_cli` when the device reported it), and a medium
confidence signal is replaced when a stronger one arrives:

1. The scan's vendor hint.
2. SNMP sysObjectID (IANA enterprise number), then sysDescr (needs the `snmp` extra).
3. The SSH banner: Cisco and Fortinet name themselves (medium confidence for Fortinet);
   a Debian or Ubuntu tag means a Linux host (medium). A stock OpenSSH banner is
   ignored, since Junos, EOS and others show one.
4. TLS certificate subject and issuer, when the maker's name appears (medium). An
   administrator-installed certificate carries no hint.

### Rules for Juniper, Arista, Palo Alto, Fortinet, Aruba and Linux

These rules files are for hosts graded without a login. Each platform entry holds
firmware floors for SSH and a list of `pqc_features`: what the vendor documents (the
release with the feature, where it applies, how to enable it, or that none is documented)
with the document's URL in `source` and the date it was read in `checked_on`. A
`since: null` entry means nothing was found in the vendor's public documents on that
date, not that the vendor confirms the gap.

| Platform | SSH floor | Documented path (first release) |
| --- | --- | --- |
| Junos OS | 26.2R1 | SSH sntrup761 (pre-standard) 26.2R1; IPsec post-quantum pre-shared keys 22.4R1 (some SRX); no ML-KEM, no TLS |
| Junos OS Evolved | 25.4R1 | SSH sntrup761 (pre-standard) 25.4R1 (ACX, PTX, QFX) |
| Arista EOS | 4.37.0F | TLS 1.3 ML-KEM groups 4.35.0F; SSH mlkem768x25519 and sntrup761 4.37.0F (first documented); none for IPsec |
| PAN-OS | none documented | IPsec hybrid keys 11.2 (pre-shared keys 11.1); TLS 12.1.2; none for SSH |
| FortiOS | 8.0.0 | SSH ML-KEM 8.0.0; IPsec ML-KEM (RFC 9370) 7.6.1, FIPS 203 groups ML-KEM-512/768/1024; HTTPS management 7.6.5 |
| FortiWeb | none documented | TLS 1.3 ML-KEM groups and ML-DSA signatures 8.0.3 (WAF listener and backend connection); SSH and IPsec not read |
| Aruba AOS-CX | 10.18 | SSH ML-KEM 10.18 (default); none found for TLS or IPsec |
| Aruba ArubaOS (AOS-8) | none documented | IPsec post-quantum pre-shared keys 8.10 (mandatory mode 8.13), site-to-site only; none found for SSH or TLS |
| Linux (OpenSSH) | 9.0 | sntrup761 9.0 (default); mlkem768x25519 9.9 (default since 10.0) |

Where a host's key exchange is still classical, the matching pillar gets a "Vendor path"
note with this information. The note does not change a rating. A wire-graded host
reaches these rules only when its operating system and release are known: netpqc reads
them from the SNMP system description (plus the vendor's version object for PAN-OS and
FortiOS) or, for Linux, from the OpenSSH banner. Without SNMP, it has no rules. For
Linux the "version" compared is the OpenSSH version, not the distribution's, and a
server whose algorithm list was read is not gated on it, since a distribution may
backport an exchange (the Ubuntu 22.04 8.9p1 in the lab capture offered
`sntrup761x25519-sha512@openssh.com`; another build, or a restricted `KexAlgorithms`, may
not). The Linux rules do not assess the platform (the banner says nothing about the
distribution's boot chain), so `not_assessed: true` keeps the null platform floor from
reading as "no release has PQC": an OpenSSH older than 9.0 is an upgrade, not an isolation
candidate.

### Lab captures

`tests/lab/*.json` hold what real servers sent to the SSH and TLS probes: Debian 12 and 13
and Ubuntu 22.04 and 24.04 OpenSSH, and nginx on OpenSSL 3.0 and 3.5, plus nginx variants that
accept only AES-256-GCM and only AES-128-GCM. The tests replay them
through the real probers and check the result against facts read from the server itself
(`sshd -T`, `openssl s_client`, and `nmap --script ssl-enum-ciphers` for the accepted cipher
suites). The AES-only nginx variants pin the three support outcomes: AES-256-GCM only is
enforced, stock nginx supports it but does not enforce it, AES-128-GCM only has no compliant
cipher. `python -m netpqc.discovery.capture` records a new one from
a lab host; `tests/lab/containers.sh` shows how these were made. There are no captures from
Juniper, Arista, Palo Alto or Fortinet devices, which need licensed images, so their
sysDescr formats, SSH banners and certificate names are still unverified. A capture from
one is welcome.

The banner and certificate patterns for makers other than Cisco are not yet checked
against real devices; treat a medium-confidence vendor as a lead and set a hint to
confirm it.
