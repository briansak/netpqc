# CNSA 2.0 risk matrix

Every evaluated host gets a risk matrix, stored with the scan host (`matrix`,
`cnsa_status`) and shown in reports. When the request sets `eval_standard`
(`CNSA_2_0` or `NIST_PQC`), one finding per pillar is added as well. These
findings use category `transport` and the protocol names below; they never
change the gated transport/platform pillar statuses.

| Pillar | Rated from (first available) |
| --- | --- |
| `ssh_kex` | SSH probe, then CLI / NETCONF / RESTCONF configuration |
| `https_kex` | TLS probe (versions and accepted groups), then configured TLS |
| `host_key` | SSH probe (key types, sizes, signature hashes), then configuration |
| `cert_key` | TLS probe certificate and the CA certificates the server sent with it, then keystore certificates, then Redfish (BMC HTTPS certificate), then CT logs |
| `ike_kex` | IKEv2 probe; only for hosts scanned with `ikev2` |
| `cnsa_approval` | All of the above plus symmetric ciphers and MACs (TLS, SSH, IKE, BMC policy) and BMC management protocols |

Tiers, from best to worst:

| Tier | Meaning | Examples (CNSA 2.0) |
| --- | --- | --- |
| `COMPLIANT_CNSA2` | CNSA 2.0 algorithms only | ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512 |
| `TRANSITION_HYBRID_OR_MIXED` | PQC or hybrid offered, possibly next to classical | X25519MLKEM768, SecP384r1MLKEM1024, X25519Kyber768Draft00, mlkem768x25519-sha256, ML-KEM-768, ML-DSA-65, SLH-DSA, composite certificates |
| `LEGACY_CNSA1` | Classical but CNSA 1.0 strength | RSA/DH >= 3072, P-384, P-521, TLS 1.2 |
| `EXPOSED_NON_APPROVED` | Not approved | RSA/DH 2048, P-256, X25519, Ed25519, SHA-256 in CNSA, SHA-1, MD5, 3DES, RC4, TLS < 1.2 |

Pillar status maps to the usual readiness status (and so to severity):
compliant is `ready`, transition `hybrid`, legacy `upgradable`, exposed
`vulnerable`. `UNKNOWN` means no data; `NOT_APPLICABLE` (no SSH server, no TLS
listener) produces no finding.

Combination rules: for a set of offered algorithms, all compliant is
compliant, any PQC or hybrid option makes it transition, otherwise exposed if
anything exposed is accepted, else legacy. A key is the worse of its key and
its signature hash. The overall rating is exposed if any pillar is exposed,
compliant only if every pillar was observed and compliant, transition if any
pillar is, otherwise legacy. Symmetric ciphers and MACs count as the worst one
offered (for TLS, every accepted suite, not only the negotiated one) and can only lower the
overall rating. TLS 1.2 suites with RSA key transport add a "Static RSA key exchange"
assessment (exposed: no forward secrecy) to the HTTPS pillar.

Cipher policy: under CNSA 2.0, AES-256 with GCM is compliant. AES-256 in CTR or CBC, and
TLS 1.2 suites that pair AES-256 with SHA-384 but not GCM, are `transition`: AES-256 is
quantum-resistant, but the NSA's algorithm table says only "AES, 256-bit keys" and leaves the
mode open, while its TLS 1.3 and SSH profiles (IETF drafts by NSA authors) allow only
AES-256-GCM. AES-192, AES-128 and ChaCha20 are exposed. Under NIST PQC every AES mode at 128
bits or more is compliant. MACs and PRFs need SHA-384 or SHA-512; SHA-1 and MD5 are exposed.
The rule is in the `symmetric` and `ike_transforms` sections of `catalog.yaml`.

Under `NIST_PQC`, ML-KEM-768, ML-DSA-65/44 and SLH-DSA are compliant, and
128-bit-security classical algorithms (RSA-2048, P-256, X25519, SHA-256) are
legacy instead of exposed. CNSA 2.0 also counts ML-KEM-768 as transition
(CNSA requires ML-KEM-1024), and there is no compliant SSH key exchange yet,
since every standardized PQC SSH KEX is a hybrid. mlkem768x25519-sha256 needs
OpenSSH 9.9 or later.

IKE groups: DH group 21 (P-521) and 20 (P-384) are classical and so `LEGACY`
(CNSA 1.0), not compliant; group 19 (P-256), 31 (Curve25519) and 14
(MODP-2048) are `EXPOSED` under CNSA 2.0; 1, 2, 5 and 22-24 are always exposed.
The CNSA 2.0 path for IKEv2 is ML-KEM-1024 as an RFC 9370 additional key
exchange (strongSwan `ke1_mlkem1024`). When the responder *requires* it (no SA
without ML-KEM-1024), the pillar is `COMPLIANT`; when ML-KEM is only optional,
classical-only SAs remain possible and the pillar is `TRANSITION`. This
differs from TLS, where SecP384r1MLKEM1024 is rated transition. A responder
that only speaks IKEv1 is exposed (RFC 9395).

All tiers, TLS codepoints and remediation texts are data in
`src/netpqc/standards/catalog.yaml`, validated at load, so a new algorithm or a
changed policy is a YAML change. Remediation names the offending algorithms
and gives the CNSA 2.0 migration step (for example "Enable TLS 1.3 with
X25519MLKEM768 and SecP384r1MLKEM1024 (or MLKEM1024 for CNSA 2.0)").

### Supported, not enforced versus not supported

A tier says how far an endpoint is from the standard; it does not say what fixes it. The two
fixes are different jobs, so every endpoint is also classified by whether it accepts a compliant
option at all:

| Support | Meaning | Fix |
|---|---|---|
| `enforced` | Only compliant options are accepted | none |
| `configurable` ("Supported, not enforced") | A compliant option is accepted next to non-compliant ones, for example AES-256-GCM beside AES-128-CBC, TLS 1.3 beside TLS 1.2, or ML-KEM beside X25519 | a configuration change; no upgrade is needed |
| `unsupported` ("Not supported") | No compliant option is accepted | upgrade the software or firmware (CSA Action 5), or replace or isolate the device (Action 6) |

What counts as one choice (a "support group"): the SSH ciphers, the SSH MACs, the SSH key
exchange list, the TLS cipher suites, TLS versions and key exchange groups of each TLS listener,
and the IKE key exchange, encryption, PRF and integrity transforms. A pillar and a host take the
worst of their groups, since one group with no compliant option already needs an upgrade. An
AEAD cipher makes a separate MAC unnecessary, so weak MACs next to AES-256-GCM are `configurable`.

To grade this, the TLS probe asks each listener for **every cipher suite it accepts**, not only
the one it negotiates: it offers the suites it knows (about 40 per version) and removes each pick
until the server refuses. Suites the prober does not offer (ARIA, CAMELLIA, CCM) are not listed.
TLS 1.2 suites with RSA key transport (no ECDHE or DHE) are also rated `EXPOSED` as "Static RSA
key exchange", because they give no forward secrecy.

The report shows this as a chip on each host (red "Not supported", amber "Supported, not
enforced"), a "Support and remediation" panel in the drill-down with the accepted compliant and
non-compliant options and the fix for each group, and the same chips on each probe card. The JSON
has `support` per host and per pillar with `support_groups`, plus `symmetric`; the CSV has
`support` and `support_details`; the CBOM lists every accepted suite per TLS version.

### Dated trust notices: Chrome and P-256 CA keys

Some deadlines come from outside the cryptography grade. The first one netpqc reports is Chrome's
announced block, from **2027-03-15**, of TLS certificates whose chain to a Chrome Root Store root
has a CA certificate (root, intermediate or cross-certificate) with an ECDSA P-256 key. A leaf
with a P-256 key is not affected, and the date applies whenever the certificate was issued. The
sources are the Chrome Root Program announcement on the CCADB mailing list (2026-12-03) and the
Chrome blog post "Keeping HTTPS Connections Safe in Chrome"; both URLs are in the catalog and in
the finding's evidence. This is an announced plan, so check it before relying on the date.

The finding `CHROME_P256_CA_DISTRUST` (certificate pillar, TLS, tagged TNFL and CSA Action 4)
is raised once per host and lists every listener it applies to:

| Confidence | Seen | Status |
|---|---|---|
| certain | A CA certificate the server sent (intermediate or root) has an ECDSA P-256 key | `VULNERABLE` (severity high) |
| probable | The server did not send its issuing CA, but the last certificate it sent is signed with ECDSA and SHA-256, which a P-256 CA produces | `UPGRADABLE` (severity medium) |

Self-signed certificates and chains with only P-384, RSA or other CA keys produce nothing. Two
limits are stated in every finding: netpqc holds no trust store, so it cannot tell a publicly
trusted chain from a private PKI, and **private PKIs are not blocked by Chrome**; and a
"probable" result is a hint from the signature, not proof. The finding adds no tier effect of
its own (a P-256 CA a server sends is already rated in `cert_key`, see
[Discovery](discovery.md)). It adds a note to the certificate pillar, appears in "What to fix"
with the replacement advice (a chain with P-384 or RSA of at least 3072 bits, installed before
the date), and adds a line to the report headline. The date, text and sources are `trust_notices` in `catalog.yaml`.

### Protocols read from configuration

Some protocols are invisible on the wire: BGP authentication, SNMPv3, MACsec, RADIUS and
TACACS+ transport, 802.1X and NTP. A `ProtocolConfig` observation (protocol, service,
normalized settings, optional key length in bits) records one of them as configured, and
`HostSnapshot.protocol_configs` carries the list. Each is graded by what its security
rests on, and no pillar is added:

| Class | Security rests on | Tier |
| --- | --- | --- |
| `asymmetric` | A public-key exchange or signature (EAP-TLS, RadSec, NTS, keys handed out by an EAP session). No post-quantum option exists yet | `legacy` |
| `symmetric_psk` | A pre-shared symmetric key and algorithm. Quantum-resistant at 256-bit strength; CNSA 2.0 needs AES-256, SHA-384 or SHA-512 and a 256-bit key | `compliant`, or `exposed` for AES-128, SHA-256 and shorter keys (NIST PQC accepts 128-bit) |
| `weak` | MD5, SHA-1, DES, plaintext, or no protection | `exposed` |

The worst recognized setting decides a configuration's tier, and the worst configuration
decides the group, which can lower the overall rating but never raise it, like weak
symmetric ciphers. Unrecognized protocols or values rate `UNKNOWN` and change nothing. The
vocabulary (`config_protocols` in `catalog.yaml`) is `snmp` (version, level, auth, priv),
`bgp` (auth, mac), `macsec` (cipher_suite, key_source), `radius` and `tacacs` (transport),
`eap` (method) and `ntp` (auth). The report shows a "Configured protocols" panel for each
host, the JSON has `config_protocols` and `protocol_details`, and the CSV has
`protocol_details`.

#### What the Cisco collector reads for Secure Boot and the trust anchor

| Fact | Command | Rule |
| --- | --- | --- |
| Hardware trust anchor | `show platform hardware authentication status` | every switch `Passed`: present; any `Not Available`: missing; anything else: unknown |
| Secure Boot | `show platform integrity` with the trust anchor above | no command states it, so it is derived: **present** when the hardware passed authentication and the platform reports boot measurements; **missing** when it shows no measurements (`failed to get ...`) and no hardware authentication; anything in between stays unknown |
| Software signatures | `show software authenticity running` | every signed part is read and rated (see below); whether a signature is valid is not verified. A device that reports the command unavailable is noted as such |

`Not Available` and the `failed to get ...` lines were captured from a virtual Catalyst 9000
(C9KV, IOS-XE 17.15.01), which has no trust anchor, so such a device is rated as lacking
Secure Boot and a trust anchor. `Passed` and real boot hashes were captured from a physical
Catalyst 9200CX (IOS-XE 26.02.01), which is rated as having a trust anchor and Secure Boot. Other platforms may word these differently; anything the parser does not
recognize is left unknown rather than guessed. A command the device rejects is noted and
skipped.

#### Software signatures

`show software authenticity running` lists one block per signed part: each package, the
`SYSTEM IMAGE`, `ROMMON` and the `Microloader`. Every block with a signature is kept, with its
image type, signer, hash and verifier. Each one is rated against CNSA 2.0 by the signature
it carries:

| Signature | Rating |
| --- | --- |
| ML-DSA-87 (`MLDSA` with variant 87, shown as `MLDSA87`) | compliant |
| LMS (ROMMON on IOS-XE 26.2.1 and later) | compliant (SP 800-208, approved for firmware and software signing) |
| RSA by size, with the hash | never compliant under CNSA 2.0: a 2048-bit key is exposed, 3072 bits and above are legacy (CNSA 1.0 only). A weaker hash than SHA-384 lowers the rating, and the note says so |
| HMAC (the hardware-anchored `Microloader`) | not rated: it is not a public-key signature |
| anything else | not rated; the note names the algorithm |

The software rating is shown in its own panel with a per-component table. It is informational:
it does not change the host's CNSA tiers, which still come from the key exchange, certificate and
configuration pillars. A part rated exposed becomes a `SOFTWARE_SIGNATURE_NOT_APPROVED` platform
finding (`VULNERABLE`); a legacy part becomes an `UPGRADABLE` finding. The remediation asks the
vendor for a release signed with ML-DSA-87 or LMS.

#### What the Cisco collector reads for protocols

The Cisco IOS / IOS-XE collector reads these over SSH, with fixed read-only `show`
commands (all on the allowlist):

| Protocol | Command | Graded on |
| --- | --- | --- |
| SNMPv3 | `show snmp user`, `show snmp group` | auth and privacy algorithms, and the lowest level the user's group accepts |
| SNMPv1/v2c | `show running-config \| include ^snmp-server community` | each community counts as `v2c` (read-only or read-write); the string is dropped |
| BGP | `show running-config \| section ^router bgp`, `... section ^key chain` | TCP MD5 (`password`), TCP-AO (`ao KEYCHAIN`, with the key chain's MAC), or none; per neighbor, including peer-group and `inherit peer-session` settings and VRFs |
| MACsec / MKA | `show running-config \| include ^interface\|^mka policy\|...macsec...` | the policy's cipher suite (GCM-AES-128 when none is named, as Cisco documents), pre-shared key or 802.1X, and the CAK length from the CMAC algorithm |
| RADIUS, TACACS+ | `show running-config \| section ^radius\|^tacacs` | RADIUS `udp` or `tls`/`dtls` (RadSec); TACACS+ `md5` with a shared key, `unencrypted` without one |

These come from configuration, so the report shows what is configured, not what a
session negotiated. Things to know:

- **Secrets pass through the session.** Those running-config lines can carry
  obfuscated keys (`key 7 ...`, `password 7 ...`) and community strings, and type 7 is
  reversible. The parsers match only the lines they need and copy nothing secret into a
  model, note or log; only a key length is kept. Use a read-only account all the same.
- A command the device rejects is noted on the host and skipped; one unsupported feature
  does not hide the others. An empty answer means the feature is not configured.
- A MACsec policy that offers several cipher suites is graded on the weakest, since any
  could be negotiated.
- Not collected: **NTP authentication and NTS**, and **EAP method** (the switch does not
  know it; the RADIUS server decides it). **NETCONF/RESTCONF** do not carry these yet:
  the standard YANG models do not tie a BGP neighbor to its key chain.
- The command syntax follows Cisco's IOS-XE documentation. It has not been run against a
  physical device here; the parsers are tested on documented output and the layouts above.

Only Cisco has a configuration collector for these. Juniper, Arista, Palo Alto and Fortinet
hosts are graded from the wire and from rules until a collector exists, so their configured
protocols do not appear in the report. A Linux login adds package versions and listening
ports, but not `sshd` configuration (that needs root); its SSH algorithms come from the SSH
probe.
