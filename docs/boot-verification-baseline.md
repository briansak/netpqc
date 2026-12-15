# Boot and software verification: vendor baseline

What each vendor documents for checking that the boot chain and the running software are
signed or verified, and what netpqc can read over SSH without changing anything. This is
the baseline to test against on real hardware. Each row says where the statement came from,
so a claim can be re-checked on the device. Entries are added as vendors are read.

## Cisco IOS-XE (implemented)

| Fact | Command | Read by netpqc |
| --- | --- | --- |
| Hardware trust anchor | `show platform hardware authentication status` | yes |
| Boot measurements | `show platform integrity` | yes |
| Signatures on every signed part (packages, system image, ROMMON, Microloader) | `show software authenticity running` | yes, rated per component (see [risk matrix](risk-matrix.md#software-signatures)) |
| Signature keys | `show software authenticity keys` | no (deferred: not yet sampled) |
| Line-card / module state | `show module` | no (deferred: not yet sampled) |

Secure Boot is derived from the trust anchor and measurements, because no Cisco command states it.

## Arista EOS

Source: [EOS 4.37.0F, Switch Booting Commands](https://www.arista.com/en/um-eos/eos-switch-booting-commands), read 2026-12-14.

### What the page documents

- **Secure Boot is set and read with `securebootctl`**, which the page describes as validating
  "the cryptographic signature of the EOS software image before execution". Subcommands:
  - `securebootctl secureboot [-enable | -disable | -display]`
  - `securebootctl cert [[-add path] -delete | -display]`
  - `securebootctl aristacert [-disable | -enable | -display]`
  - `securebootctl abootpassword [-disable | -enable | -display]`
  - `securebootctl measuredboot` (enable, disable, or display measured boot)
- **The `securebootctl` examples are shown at the `Aboot#` prompt**, not at the EOS CLI. Aboot
  is the boot loader; the switch reaches it only during a reload, when the console shows
  "Press Control-C now to enter Aboot shell".
- **`show platform bios`** (EXEC) prints the Running, Programmed and Fallback Aboot versions.
  `show platform bios history` lists installs by date, and `history detail` adds a hash prefix
  per install. These identify the boot loader; they do not state whether it verified.
- **`show boot-config`** (shown in global configuration mode in the examples) prints the
  software image path (`Software image: flash:/EOS.swi`), console speed, and whether an Aboot
  password is set. It also prints the encrypted Aboot password string, so it is not safe to
  collect whole.
- **`show reload cause`** and `show reload` describe the last reload and any scheduled one.

### What netpqc can read over SSH without changing the device

| Fact | Command | Status |
| --- | --- | --- |
| Boot loader version, running and programmed | `show platform bios` | candidate; not implemented |
| Boot loader install history | `show platform bios history` | candidate; not implemented |
| Software image path | `show boot-config` | candidate, but it also returns the encrypted Aboot password: parse only the `Software image` and `Console speed` lines, never store the password line |
| Secure Boot state, certificates, Arista certificate, measured boot | `securebootctl ... -display` | **not documented for EOS EXEC**; the page shows it only at the Aboot prompt, so not collected |

### Why Secure Boot state is not collected

- Aboot is entered by reloading the switch and pressing Control-C at the console. A reload
  interrupts traffic. netpqc's collectors are read-only and do not reload devices, so this
  is out of scope unless you approve a planned maintenance window.
- The page gives no EXEC-mode command for Secure Boot, signature validity, or measured-boot
  results. So a netpqc rating for Arista can say only what the boot loader version shows, not
  whether Secure Boot is on.
- The page says `Command Mode: EXEC` for `securebootctl`, but every example is at `Aboot#`.
  Confirm on the first hardware test whether any `securebootctl` subcommand also runs from EOS
  EXEC on that release before relying on this page.

### What to check on the first Arista hardware test

1. `show platform bios`, `show platform bios history`, `show boot-config` (keep only the
   `Software image` and `Console speed` lines), `show reload cause`. Record the output as a
   fixture, with the password line removed.
2. Whether `securebootctl secureboot -display` works from EOS EXEC or only from Aboot (check
   with a maintenance window, not during a scan).
3. Whether the EOS version reports the same command set as 4.37.0F.
4. Whether `show reload cause` or any EXEC command reports a signature failure after an
   unsigned image is refused (lab only).

### Arista's PQC rules

Already in the rules catalog: no documented SSH post-quantum option, and TLS 1.3 ML-KEM groups
from 4.35.0F (see [vendors](vendors.md#rules-for-juniper-arista-palo-alto-fortinet-aruba-and-linux)).
This page does not change those rules.

### Control Plane Security page (TLS and SSL profiles)

Source: [EOS 4.37.0F, Control Plane Security](https://www.arista.com/en/um-eos/eos-control-plane-security), read 2026-12-14.

- **ML-KEM groups are supported, and are not the default.** The SSL profile accepts MLKEM512, 768
  and 1024 and the hybrids SecP256r1MLKEM768, X25519MLKEM768 and SecP384r1MLKEM1024 through
  `key-establishment-group`. The default list is classical only
  (`ecdh_x25519:secp256r1:ecdh_x448:secp521r1:secp384r1:ffdhe2048` to `ffdhe8192`).
- **TLS 1.3 is not in the default version list.** "By default, TLSv1, TLSv1.1, and TLSv1.2 are
  enabled." A profile needs `tls versions 1.3` for any of the groups above to apply. A wire probe of
  a default-configured EOS switch should therefore show TLS 1.2 or lower and a classical group. That is the
  expected result on a default box, not a fault in the probe.
- **No post-quantum or elliptic-curve certificate is documented.** On-box key generation is RSA only
  (2048, 3072 or 4096), and the certificate guidance is RSA of at least 2048 bits with SHA-2. No ML-DSA.
  Under CNSA 2.0 that leaves certificate authentication exposed or legacy even where the key exchange is hybrid.
- **`fips restrictions`** is a per-profile switch. The page does not say whether it removes the ML-KEM groups.
- The page gives no release for the groups (it is the 4.37.0F manual); 4.35.0F comes from the release notes in the rules.
- **Scope.** The page states no platform limit. The rules treat these software features as applying to
  all EOS models, since EOS is one image across the hardware. That is not assumed for boot and hardware
  features: the Secure Boot items above stay unverified until tested.

## Fortinet FortiOS

Sources, read 2026-12-14 (FortiOS 8.0.3 unless noted):
- [Post-Quantum Cryptography for IPsec key exchange](https://docs.fortinet.com/document/fortigate/8.0.3/administration-guide/229631/post-quantum-cryptography-for-ipsec-key-exchange): the IPsec CLI, the FIPS 203 groups and a per-tunnel verification output.
- [Security](https://docs.fortinet.com/document/fortigate/8.0.3/administration-guide/694537/security): the index page only; its topics link to the pages below.
- [BIOS-level signature and file integrity checking](https://docs.fortinet.com/document/fortigate/8.0.3/administration-guide/249947/bios-level-signature-and-file-integrity-checking)
- [Real-time file system integrity checking](https://docs.fortinet.com/document/fortigate/8.0.3/administration-guide/226732/real-time-file-system-integrity-checking)
- [HTTPS management and post-quantum TLS algorithms](https://docs.fortinet.com/document/fortigate/8.0.3/administration-guide/980825/https-management-and-post-quantum-tls-algorithms)
- [Post-Quantum Cryptography for Agentless VPN](https://docs.fortinet.com/document/fortigate/8.0.3/administration-guide/43632/post-quantum-cryptography-for-agentless-vpn) and [Post-Quantum Cryptography support in SSL deep inspection](https://docs.fortinet.com/document/fortigate/8.0.3/administration-guide/771310/post-quantum-cryptography-support-in-ssl-deep-inspection): read from search results, not in full.
- Not read: "Post-Quantum Cryptography in FortiOS", the overview the HTTPS page links to. Its URL was not found.

### What the pages document

- **Firmware and engine files are dually signed**: "by the Fortinet CA and a third-party CA".
  The page does not name the signature algorithm, so there is no PQC or classical algorithm to rate.
- **BIOS checks run at three stages**: on upload (while FortiOS runs), at boot before the kernel
  is mounted, and as files are mounted (signed hashes of kernel, filesystem and executables).
- **Security level** is High or Low (older BIOS: 0, 1, 2). High accepts only certified images;
  Low accepts uncertified images with a warning. The page says the level "can be verified using
  the command `get system status`". It does not say that command reports signature results.
- **The integrity check on important files always runs** for GA, SA, Beta and Top3 images,
  whatever the security level. A failed check halts boot.
- **Real-time file-system integrity**: executables and shared libraries are hashed at build; the
  hash list is signed with the firmware. A mismatch blocks the binary and reboots the unit.
  Events are logged as 20230 to 20234. The page documents no status command, only logs.
- **HTTPS management** (admin GUI) negotiates hybrid PQC automatically when the client supports it,
  for example X25519MLKEM768. The page says "no manual configuration is required" and
  "no option in CLI". It also mentions "PQC certificates" without naming the algorithm.
- **Agentless VPN** takes TLS groups from `config vpn ssl settings` / `set tls-groups`, including
  ML-KEM and hybrid groups.
- **SSL deep inspection** handles hybrid and pure ML-KEM groups, and ML-DSA-44, -65 and -87 for TLS
  authentication in flow mode. This is about traffic the device inspects, not the device's own
  endpoint. Keep it separate in the rating.
- **FIPS-CC mode**: PQC groups are "currently unavailable" there, pending FIPS 140-3 approval.

### What netpqc can read without changing the device

| Fact | How | Status |
| --- | --- | --- |
| Admin HTTPS key exchange | TLS probe (no login) | candidate: a hybrid group should rate as transition, per the catalog |
| SSH key exchange | SSH probe (no login) | rules already cover it (`fortinet.yaml`, `8.0.0`) |
| Security level, FIPS-CC mode | `get system status` | candidate; no Fortinet login collector exists yet |
| TLS groups for SSL VPN | `show vpn ssl settings` (not in these pages) | not verified; check on device |
| Firmware signature result | none documented | not collected |
| Real-time integrity events | logs 20230 to 20234 | not collected; a log read is not in the read-only set |

### Differences from the current rules

- `src/netpqc/rules/fortinet.yaml` sets `platform.min_version_for_pqc: null` with the note "No
  document found describing post-quantum firmware signing or secure boot". The pages above do
  document firmware signing and secure boot. They do not show a PQC signature, so the note still
  holds, but it should be reworded to say so and cite the BIOS page.
- The rules cite FortiOS 7.6.5 for HTTPS PQC (source: the 7.6.0 new-features page). The 8.0.3
  page does not state a release, so that date is not confirmed here. Check it on the first
  hardware test, or against the 7.6.0 page.

### IPsec key exchange (FortiOS 8.0.3)

- **Mechanism**: hybrid key exchange per RFC 9370, with the IKE_INTERMEDIATE exchange from RFC 9242
  carrying the extra key exchanges during SA setup, and IKE_FOLLOWUP_KE for rekeys and child SAs.
  Up to seven additional rounds (`addke1` to `addke7`), up to three groups in each round.
- **Groups**: FortiOS accepts several KEMs. The page says only ML-KEM-512, ML-KEM-768 and ML-KEM-1024
  are standardized by NIST and FIPS 203 compliant. BIKE, HQC and FRODO are accepted too, and the
  page's own debug output negotiates them. Under CNSA 2.0 only the ML-KEM parameter sets count, and
  a proposal that includes BIKE, HQC or FRODO is not FIPS 203 in those rounds.
- **CLI**: `set addke1 ... addke7` on the phase 1 and phase 2 interfaces, and `set childless-ike enable`
  on phase 1. The page's examples use numeric group IDs (35, 36, 37, 1083, 1090) without a table. The
  debug output names the first round as ML-KEM-512, so 35 is probably ML-KEM-512, but the mapping is not
  stated in the text. Do not parse the numbers until the table is found.
- **Verification on the device** (the one read-only check the page gives): `diagnose vpn ike gateway list`
  shows `PQC-KEM (IKE): yes` and `PQC-KEM (all IPsec): yes` per tunnel. `diagnose debug application ike -1`
  shows the proposal and the `ADDKE negotiated` line. Both are `diagnose` commands, so they are a
  troubleshooting route and need a check of how they behave on a production unit before a scanner uses them.
- **Release**: the page gives none. The 7.6.1 release in the rules comes from the 7.6.1 release notes.
- **FIPS-CC mode**: the page does not say whether IPsec ML-KEM is available there. The HTTPS page says PQC
  groups are unavailable in FIPS-CC mode, so this stays unknown until checked.

### What to check on the first Fortinet hardware test

1. `get system status`: record the security level, any firmware or signature line, and whether
   FIPS-CC mode is on.
2. TLS probe of the admin HTTPS port: record the negotiated group and the server certificate's
   key type ("PQC certificates" is claimed, not described).
3. The SSL VPN TLS group list, if the VPN feature is in use.
4. Whether any read-only command reports the real-time integrity state. Do not infer it from logs.
5. An IPsec tunnel with ML-KEM rounds: `diagnose vpn ike gateway list`, recording the `PQC-KEM` lines and
   the proposal. Check whether a probe can read the negotiated groups without a login.
6. Whether IPsec ML-KEM works with FIPS-CC mode on.

### FortiWeb 8.0.8: PQC support (introduced in 8.0.3)

Source: [Post-Quantum Cryptography (PQC) Support (8.0.3), FortiWeb 8.0.8 Administration Guide](https://docs.fortinet.com/document/fortiweb/8.0.8/administration-guide/426552/post-quantum-cryptography-pqc-support-8-0-3), read 2026-12-14.

FortiWeb is Fortinet's web application firewall, not a FortiGate. Its releases are numbered
separately (FortiWeb 8.0.3 is not FortiOS 8.0.3), so it is a platform of its own in
`fortinet.yaml`. Before this page was read, netpqc treated any Fortinet system description
that began with "Forti" as FortiOS, which would have applied the FortiGate rules to it. That is fixed:
only FortiGate, FortiWiFi and FortiOS descriptions map to FortiOS, and FortiWeb maps to its own rules.
Other Fortinet products (FortiSwitch, FortiAP, FortiManager, FortiAnalyzer) now get no identity.

- **Key exchange**: TLS 1.3 groups mlkem512, mlkem768, mlkem1024, secp256r1mlkem768,
  secp384r1mlkem1024 and x25519mlkem768, through OpenSSL 3.5.
- **Signatures**: ML-DSA-44, -65 and -87 in TLS 1.3, "with certificate selection available in CLI".
  This is the first vendor page read that offers ML-DSA for the TLS endpoint itself. ML-DSA-87 is
  the CNSA 2.0 parameter set; the page does not say how an ML-DSA certificate is created or installed.
  SLH-DSA is not supported.
- **Where it applies**: the client-side handshake (server policy) and the proxy-to-backend connection
  (server pool). Because FortiWeb terminates TLS for the sites it protects, a wire probe of its listener
  sees these settings, unlike a firewall that only inspects passing traffic.
- **Configuration**: CLI only, and only for TLS 1.3 (`set tls-v13 enable`, `set tls-pqc-support enable`,
  `set tls-pqc-groups ...`). The page does not say whether PQC is on by default, so a default FortiWeb
  should be expected to show classical groups until it is turned on.
- **Not covered**: the FortiWeb management GUI and SSH, IPsec, boot verification and firmware signing.
  FortiWeb entries in the rules therefore have no SSH or IPsec statement, not a "none found".

## HPE Aruba (AOS-CX switches, AOS-8 controllers and access points)

Sources, read 2026-12-14:
- [AOS-CX 10.15, Firmware Validation](https://arubanetworking.hpe.com/techdocs/AOS-CX/10.15/HTML/hardening/Content/Chp_hard-mgmt/firmw-valid.htm) and the same text in the [AOS-CX 10.16 Hardening Guide](https://arubanetworking.hpe.com/techdocs/AOS-CX/10.16/PDF/hardening.pdf) (all switch series).
- [show images, 10.14 Fundamentals (6200)](https://arubanetworking.hpe.com/techdocs/AOS-CX/10.14/HTML/fundamentals_6200/Content/SysHW_cmds/sho-ima-10.htm), [10.16 Fundamentals (4100i, 6000, 6100)](https://arubanetworking.hpe.com/techdocs/AOS-CX/10.16/PDF/fundamentals_4100i-6000-6100.pdf), and `show boot-history` in the [10.17 Fundamentals (6300, 6400)](https://arubanetworking.hpe.com/techdocs/AOS-CX/10.17/PDF/fundamentals_6300-6400.pdf).
- [show system, CLI Reference (9300S, 10040)](https://support.hpe.com/hpesc/public/docDisplay?docId=sd00007225en_us&docLocale=en_US&page=GUID-C6F28156-0C52-423E-89CE-BEEC585D6770.html), read from a search result.
- [secure-mode (ServiceOS), 10.17](https://arubanetworking.hpe.com/techdocs/AOS-CX/10.17.1000/HTML/Diagnostics_6300-6400/GUID-35833F13-E188-4B09-BE9C-80CC69B6BF7D.html).
- AOS-8: [show tpm](https://arubanetworking.hpe.com/techdocs/ArubaOS/oxygen/AOS-8%20Command%20Line%20Interface%20Guide/s/show-tpm.html), [show ap debug system-status](https://arubanetworking.hpe.com/techdocs/CLI-Bank/Content/aos8/sh-ap-dbg-sys-st.htm), the [AOS-8 CLI Reference Guide](https://arubanetworking.hpe.com/techdocs/ArubaOS-8.x-Books/ArubaOS-8.x-CLI-Reference-Guide.pdf) (`show whitelist-db cpsec`), and [Troubleshooting Control Plane Security](https://arubanetworking.hpe.com/techdocs/Archived/AOS-8/ArubaOS_85_Web_Help/Content/arubaos-solutions/controlplane/trou-cpse.htm) (8.5, archived).

### Claims checked against the vendor pages

An earlier summary said that on AOS-CX, `show system` or `show boot-history` verify the active
firmware and boot integrity, and that on access points `show ap debug system-status` shows
TPM-backed certificate health. The vendor pages do not say that:

| Claim | What the documentation says |
| --- | --- |
| `show system` verifies boot integrity | It "shows general status information about the system" (the page lists CPU, contact, location and the ServiceOS password prompt). No security or boot-integrity field is documented. |
| `show boot-history` verifies boot integrity | It lists the current boot and up to three previous ones, with boot ID, uptime and the reason for each reboot. It is a history, not a check. |
| The active firmware is verified with those two | The documented check is `show images verify primary` or `secondary`. `show images` lists version, size, date and SHA-256 of each image and which one is active. |
| `show ap debug system-status` shows TPM-backed certificate health on an AP | The documented output is bootstrap data, interface and radio counters, uptime, boot version and crash information. TPM is not listed, and the page says to run it "under the guidance of technical support". |
| (not in the summary) TPM state | `show tpm cert-info`, `errorlog` and `version` are controller commands; the 8.5 page says `cert-info` "works only on hardware controllers". |
| Aruba Central shows TPM certificate health | Not checked: no Central documentation was read. It is a cloud console, not a device command. |

### What the pages document for AOS-CX

- **Firmware is signed by HPE, verified at download and at every boot.** The public keys are in the
  bootloader and the firmware. The signature is **RSA-3072 with SHA-256**. If validation fails at
  boot, the switch stops and drops to the ServiceOS login with `Signature verification failed`,
  `Signature not found` or `Invalid signature`. The switch also refuses to download an unsigned image.
- **`show images verify primary|secondary`** checks that the image in the boot bank has a valid
  signature and is compatible with the system. Documented outputs: `The primary image is valid`
  and `The image does not contain a signature`.
- **`secure-mode status`** is a ServiceOS command (serial console only, reached by rebooting to
  ServiceOS). Enhanced mode disables `start-shell` and several ServiceOS commands, and changing
  modes zeroizes the filesystem. It is not readable over SSH.
- **No TPM, measured boot or hardware trust anchor** appears in the Hardening Guide.

Rating note: under CNSA 2.0 the catalog rates RSA-3072 as legacy and SHA-256 as exposed for signing,
so AOS-CX firmware signatures rate as exposed, and no post-quantum option is documented.

### What the pages document for AOS-8 (controllers and campus APs)

- **`show tpm cert-info`, `errorlog`, `version`** show whether the TPM and factory certificates are
  installed, on a hardware controller. `Cannot get TPM and Factory Certificate Info` means they
  may be missing or corrupted.
- **AP certificate state** is read from the controller: `show whitelist-db cpsec` (also
  `show allowlist-db cpsec`) lists campus APs, with states including `certified-factory-cert`
  and `approved-ready-for-cert` (CLI reference) and `certified-hold-factory-cert` and
  `certified-hold-switch-cert` (8.5 troubleshooting page). That is control-plane certification,
  not the AP's own boot verification.
- **No AP secure-boot statement** appears in the AOS-8 CLI reference.

### What netpqc can read without changing the device

There is no Aruba login collector, so none of these are read yet.

| Fact | Command | Status |
| --- | --- | --- |
| Image versions and SHA-256 | `show images` | candidate (AOS-CX) |
| Image signature check | `show images verify primary` | candidate; confirm it has no side effects and how long it takes before adding it to the read-only list |
| Reboot history | `show boot-history` | candidate; not an integrity result |
| Controller TPM and factory certificates | `show tpm cert-info` | candidate (AOS-8 hardware controllers) |
| AP certification state | `show whitelist-db cpsec` | candidate (AOS-8) |
| Secure mode | `secure-mode status` | not collected (ServiceOS only) |

### What to check on the first Aruba hardware test

1. On AOS-CX: `show images`, `show images verify primary`, `show boot-history`, `show system`.
   Record whether `show system` has any security line, and how long the verify takes.
2. Whether any EXEC command reports secure mode, or only `secure-mode status` in ServiceOS.
3. On an AOS-8 hardware controller: `show tpm cert-info` and `show whitelist-db cpsec`.
4. Whether an AP or Central shows anything about boot verification that the CLI pages omit.

## Palo Alto Networks PAN-OS

Sources, read 2026-12-14:
- [Secure Boot Support for VM-Series on GCP](https://docs.paloaltonetworks.com/vm-series/deployment/public-cloud/set-up-the-vm-series-firewall-on-google-cloud-platform/secure-boot-support-for-vm-series-on-gcp), updated 2026-11-13. VM-Series on Google Cloud only.
- [Configure Software Integrity Checks](https://docs.paloaltonetworks.com/ngfw/administration/security-settings/configure-software-integrity-checks), updated 2026-11-20. Hardware NGFW, PAN-OS 12.1 and later.

### VM-Series on GCP: secure boot

- **Requires PAN-OS 12.1 or later, and a fresh install.** "Secure boot will not be enabled for
  upgraded VM-Series models." A VM upgraded from an older release is expected to show secure boot
  as off, even on 12.1.
- **Set in the GCP console**: UEFI boot mode, then Secure Boot, vTPM and Integrity Monitoring
  under Security and Access. Secure Boot is on by default in GCP only when it was turned on at
  instance creation.
- **Verify on the device**: `show system secure-boot status`, run over SSH to the CLI. The page
  gives no sample output, so the fields and their values are not known.
- **Downgrade** needs Secure Boot turned off in GCP first, then a restart.
- The page names no signature algorithm and no measured-boot or attestation output.
- Other clouds (AWS, Azure) and ESXi, KVM or Hyper-V are not covered by this page.

### NGFW hardware: software integrity checks

- **Runs automatically** at boot, and daily at 01:30 in the device's local time. The scheduled run
  can be moved with `set deviceconfig setting management common-criteria self-test-schedule
  software-integrity start-time <time>`, followed by a commit. That is a configuration change.
  The read-only scanner must not run it.
- **Results** are read in the GUI: Monitor > Logs > System. The page documents no CLI status
  command for the result.
- **A failed check** puts PAN-OS into maintenance mode. SELinux or IMA violations, or attempted
  violations, mean contacting the forensics team and opening a support case with a technical
  support file (TSF).
- No signature algorithm and no firmware signing scheme are named. The page is about runtime
  checks, not the boot chain.

### Vendor self-report: "Support for Post-Quantum Features"

Source: [Support for Post-Quantum Features](https://docs.paloaltonetworks.com/network-security/quantum-security/administration/quantum-security-concepts/support-for-quantum-features), updated 2026-09-28, read 2026-12-14. It is Palo Alto describing its own products ("fully support", "quantum-ready"), not an independent test. It says nothing about secure boot, firmware signing or any PQC signature on the boot chain, so it adds nothing to the boot baseline above.

| Row in the page | Release it gives | Used in the rules? |
| --- | --- | --- |
| RFC 8784 (post-quantum pre-shared keys) | 11.1 | Yes: the existing IPsec feature, now citing this page |
| Site-to-site VPN, RFC 9242 and 9370 hybrid keys | 11.2 and 12.1 | Already there (11.2, from the configuration page); this page agrees |
| Management plane TLS (firewall and Panorama) | "12.1 or higher" | Already there as 12.1.2 from the release notes. This page is coarser, so 12.1.2 stays. Check which is right on a 12.1.0 or 12.1.1 unit. |
| ETSI GS QKD 014 key distribution | 12.1 | No. A key delivery method for VPNs, not a post-quantum algorithm, and no ready or upgradable meaning |
| Cipher translation, decryption and inspection of PQ traffic, crypto agility | 12.1 | No. They act on traffic through the firewall, not on the firewall's own management or VPN endpoints, so they do not change how the host rates (the same call as Fortinet's SSL deep inspection) |
| PQ detection and control (allow or block without decrypting), visibility and logs | 10.2 and later; all non-EoL | No. Same reason |
| Quantum-Safe Security app, Strata Cloud Manager remediation | 11.2 and later | No. A cloud service, not a device property |
| "Quantum-ready" hardware: PA-x4xx (PA-400, 1400, 3400, 5400), "all other Gen5 (PA-5xx, PA-75xx...)", VM-Series; PA-5500 as "quantum-optimized" | n/a | No. See below |

**The hardware row cannot be turned into a model rule yet.** It says existing hardware can run
all the post-quantum features, which would mean no model needs a refresh for PQC. But the model
list is unclear ("PA-5xx" and "PA-75xx" are not 5th-generation families, and PA-5500 is called new),
and it says nothing about earlier families (for example PA-220, PA-800 or PA-3200 series), which
is where old PAN-OS releases are most likely to be found. `hardware_refresh_models` stays empty,
with the reason written in the rules file. If Palo Alto publishes a per-model table, that is
the document that would let a model and release be graded without a login.

### Against the current rules

`src/netpqc/rules/paloalto.yaml` has `platform.min_version_for_pqc: null` and no mention of
secure boot or integrity checks. The two pages above do not change the PQC conclusion, since they
name no PQC signature. They do add a boot-verification item the rules do not record (the 12.1
requirement and the fresh-install caveat), which should be added with these source URLs.

### What netpqc can read without changing the device

| Fact | How | Status |
| --- | --- | --- |
| Secure boot on a GCP VM-Series | `show system secure-boot status` | candidate: no sample output yet, so not added to the read-only allowlist |
| PAN-OS version (12.1 gate, fresh-install check) | `show system info` (not in these pages) | not verified on the device |
| Integrity check results | GUI logs only | not collected |
| Integrity check schedule | `show` of the common-criteria setting (not in these pages) | not verified |

### What to check on the first PAN-OS test

1. On a GCP VM-Series: `show system secure-boot status`. Record the full output, then decide
   whether to add it to the allowlist.
2. On a GCP VM-Series, and on one upgraded from an older release: confirm which one reports
   secure boot on.
3. On an NGFW: find the read-only way to see the last integrity check result (CLI or log query).
   The GUI path is documented; a CLI path is not.
4. Confirm the 01:30 default and the timezone in use, so a scan does not run into the check.

## Management-plane transport baseline

Whether each vendor's management SSH, HTTPS or API, and IPsec can use post-quantum key exchange,
as the rules record it. Each documented item sits under `pqc_features` in
`src/netpqc/rules/<vendor>.yaml` with its source URL and the date read. "None found" means the
pages read do not list it, not that the vendor denies it.

| Vendor | SSH | Web / API TLS | IPsec | Notes |
| --- | --- | --- | --- | --- |
| Cisco IOS XE | ML-KEM hybrids from 26.1 | SD-WAN control connection ML-KEM from 26.2.1 (the device's own HTTPS: none found) | ML-KEM in IKEv2 from 26.1 | All three: Cisco 8000 Series Secure Routers only, autonomous mode. Not enabled by default. No Catalyst 9000 document found. |
| Aruba AOS-CX | ML-KEM hybrid from 10.18, default | none found | none found | The 10.18 release notes list PQC for SSH only. |
| Aruba ArubaOS 8 | none found | none found | post-quantum pre-shared keys from 8.10, mandatory mode 8.13 | Site-to-site only. A pre-shared key mechanism, not a post-quantum key exchange. |
| Arista EOS | none documented | TLS 1.3 ML-KEM groups from 4.35.0F | none documented | |
| Fortinet FortiOS | ML-KEM from 8.0.0 | HTTPS management from 7.6.5 (see the note above) | ML-KEM as RFC 9370 rounds from 7.6.1 (FIPS 203 groups: ML-KEM-512, -768, -1024) | |
| Fortinet FortiWeb | not read | TLS 1.3 ML-KEM groups and ML-DSA signatures from 8.0.3, on the WAF listener and the backend connection; the management GUI is not covered | not read | A different product from FortiOS, with its own releases. See the FortiWeb section. |
| Palo Alto PAN-OS | none documented | from 12.1.2 | hybrid keys from 11.2; pre-shared keys (RFC 8784) from 11.1 | See the vendor self-report review under the PAN-OS section. |
| Juniper Junos | sntrup761 from 26.2R1 (Evolved: 25.4R1) | none found | pre-shared keys from 22.4R1 (some SRX) | |

### What the TLS block in each rules file is

The `tls:` block (`min_version: "1.3"`, `cipher_ready: [TLS_AES_256_GCM_SHA384,
TLS_CHACHA20_POLY1305_SHA256]`) is identical in every rules file on purpose. It is the grading
policy, applied to TLS settings read from a device by a login, NETCONF or RESTCONF. It does not
say what the vendor supports; that is in the table above and in `pqc_features`. The same applies
to the IKE group lists. For AOS-CX the vendor documents a configurable TLS minimum of 1.2 (default)
or 1.3 and five TLS 1.3 suites; that fact is why a device left at 1.2 can be flagged, and the
documentation says nothing about post-quantum groups.

### Open points in the existing rules

- **Cisco SSH floor.** `cisco.yaml` has `ssh.min_version_for_pqc: "17.15.01"` for IOS-XE. The
  Cisco pages read give 26.1 and only the 8000 Series Secure Routers. No source for 17.15.01 was
  found, and the check that ties a floor to the first documented release does not run for Cisco.
  Left as it was; it needs a decision.
- **Cisco SSH names.** Cisco's documented names are `mlkem768nistp256-sha256`,
  `mlkem1024nistp384-sha384` and `mlkem768x25519-sha256`. `cisco.yaml`'s `kex_ready` lists the
  last and `sntrup761x25519-sha512`, not the first two. The standards catalog already rates all
  three as transition, so the host rating is right; the vendor-rules transport check would not.
- **ArubaOS 8 detection** reads `ArubaOS (MODEL: ...), Version 8.x` from the SNMP system
  description (the format is from public detection scripts and monitoring profiles, not from a
  controller we tested). AOS-CX is recognized by enterprise number 47196 or by the release shape
  `PL.10.11.1010`; whether a given AOS-CX switch reports only that, we have not seen on hardware.

## Missing for CLI verification, per vendor

What netpqc needs and does not yet have, so each item can be sourced. An item that is a sample
of command output is marked "sample"; the rest are documents that state something.

### Cisco IOS XE

- Sample: `show software authenticity keys` (to read which key signed each part; deferred).
- Sample: `show module` (line-card state; deferred).
- A Cisco statement of which platforms and releases sign software with LMS or ML-DSA, the
  CNSA 2.0 firmware-signing algorithms. Without it the signature rating reads only what the device prints.
- Any Catalyst 9000 post-quantum SSH or TLS document, or the source for the 17.15.01 floor.
- Boot-verification commands for ISR, ASR and the 8000 Series (the commands in use are
  documented for Catalyst 9000), and for classic IOS, which has none staged.
- Sample: `show ip ssh` on an 8000 Series Secure Router with a post-quantum name enabled.

### Arista EOS

- Whether any EOS EXEC command reports Secure Boot state. The page shows `securebootctl` only at
  the Aboot prompt.
- Sample: `show platform bios`, `show platform bios history`, `show boot-config` (password line removed).
- The signature algorithm and key size Aboot checks; the page says "cryptographic signature" and no more.
- Which services use an SSL profile's key-establishment groups: the Control Plane Security page names
  syslog over TLS and the 802.1X captive portal but not the eAPI HTTPS server, so whether a TLS probe of
  the management port reflects the profile is unconfirmed.
- Whether `fips restrictions` removes the ML-KEM groups, and whether Arista documents ECDSA or ML-DSA certificates on EOS.
- Which EOS output, if any, shows a refused unsigned image, and whether measured boot has an
  EXEC-side status.

### Fortinet FortiOS

- Sample: `get system status` with the security level, and with FIPS-CC mode on.
- The algorithm behind the "Fortinet CA and third-party CA" firmware signatures.
- A status command for the real-time file-system integrity check (only log IDs 20230 to 20234 are documented).
- The algorithm of the "PQC certificates" on the admin HTTPS page, and the overview page,
  "Post-Quantum Cryptography in FortiOS", whose URL was not found.
- The source for HTTPS PQC at 7.6.5 (the 8.0.3 page states no release).
- The numeric IPsec group IDs (35, 36, 37, 1083, 1090) and which ones are ML-KEM. The 8.0.3 IPsec page
  uses them without a table.
- Whether IPsec ML-KEM works in FIPS-CC mode, and whether the 7.6.1 release is the first IPsec release (the 8.0.3 page gives none).
- FortiWeb: its management GUI and SSH behaviour, boot and firmware verification, whether PQC is on
  by default, how an ML-DSA certificate is created, the SNMP system description and version object
  (the FortiGate version object is not used for it, so a FortiWeb host has no release from SNMP yet),
  and the same for FortiSwitch, FortiAP, FortiManager and FortiAnalyzer, which now get no rules.

### HPE Aruba

- Sample: `show images`, `show images verify primary`, `show system`, `show boot-history` on AOS-CX.
- Any AOS-CX command that reports the TPM or secure mode. The TLS page refers to switches with
  a legacy TPM 1.2, so the TPM exists; no command to read it was found, and `secure-mode status`
  is ServiceOS-only.
- An HPE statement on moving the firmware signature off RSA-3072 and SHA-256.
- Sample: the SNMP `sysDescr` and `sysObjectID` of an AOS-CX switch and of an ArubaOS 8 controller.
- AOS-CX IPsec and TLS post-quantum documents, and any ArubaOS 8 SSH or TLS post-quantum document.
- How an ArubaOS 8 AP's own boot is verified (the CLI pages cover only controller-side certification).
- Aruba Central's documentation of device certificate health, if it is to be used at all.

### Palo Alto Networks PAN-OS

- Sample: `show system secure-boot status` (the page gives no output).
- A read-only way to get the software integrity check result; the page gives only the GUI system log.
- Whether the secure boot page's fresh-install rule applies to AWS, Azure and the hypervisors,
  and any hardware NGFW boot-chain document.
- The signature algorithm used for secure boot and for the integrity checks.
- Sample: `show system info`, and the `sysDescr` and PAN-OS version object on a VM-Series and on hardware.
- A per-model table for the "quantum-ready" claim: which families (including PA-220, PA-800,
  PA-3200 and PA-5200 series) can run the 11.1, 11.2 and 12.1 post-quantum features. The
  self-report page names only some models, and the names are inconsistent.
- Whether management TLS post-quantum groups start at 12.1.0 (the self-report) or 12.1.2 (the release notes).

## Other vendors

Add one section per vendor with the same three parts: what the vendor documents, what netpqc
can read without changing the device, and what to check on the first hardware test.
