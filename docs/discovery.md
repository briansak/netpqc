# Discovery methods

Each scan, or each target, chooses how hosts are discovered with
`discovery_methods` (default `["ssh"]`, the CLI collection, see [Configuration](configuration.md#discovery-and-throttling)). Methods are
combined per host into one snapshot; every piece of data records its source
(`ssh_cli`, `ssh_probe`, `tls_probe`, `netconf`, `restconf`, `snmp`, `ct_log`,
`ike_probe`, `redfish`, `mock`), which is shown on each finding and in reports. A method that fails
becomes a note on the host; the host fails only if every method failed.

| Method | Credentials | What it does |
| --- | --- | --- |
| `ssh` | device account (password or SSH key) | CLI collection, shown as "Authenticated SSH". **Cisco IOS and IOS-XE** (Netmiko) and **Linux** (non-root, fixed read-only commands). No other vendor has a CLI collector yet (see [Which vendors can be logged into](#which-vendors-can-be-logged-into)) |
| `ssh_probe` | none | SSH KEXINIT lists, then one key exchange per host key type to read its size. Never sends NEWKEYS or authenticates |
| `tls_probe` | none | Crafted ClientHellos on the TLS ports: TLS 1.3/1.2 support, every group in the catalog (ML-KEM, hybrids, drafts, classical) via HelloRetryRequest, every cipher suite the server accepts per version, then one handshake for the certificate and the chain the server sends. Stops after the ServerHello for the group and suite probes |
| `netconf` | device account (password or SSH key) | NETCONF `<get>` over SSH (port 830), RFC 6242 framing 1.0 and 1.1 |
| `restconf` | device account | `GET /restconf/data/...` over HTTPS (port 443), JSON |
| `snmp` | SNMP (extra) | sysDescr, LLDP-MIB lldpRemTable / lldpRemManAddrTable, CISCO-CDP-MIB |
| `lldp_crawl` | | Scan neighbors found by the other methods (see below) |
| `ct_logs` | none, opt-in | crt.sh lookup for DNS-name targets |
| `ikev2` | none | IKE_SA_INIT on UDP 500, then 4500 (NAT-T): accepted DH/ML-KEM groups, RFC 9370 additional key exchanges, encryption / PRF / integrity, vendor IDs. Never sends IKE_AUTH |
| `redfish` | BMC account (optional) | Redfish service root; with `NETPQC_DEVICE_REDFISH_*` also installed certificates, enabled management protocols and security policy. The TLS listener is probed too |

## Which vendors can be logged into

Live login is vendor-specific for the CLI and vendor-neutral for NETCONF and RESTCONF:

| Vendor | CLI (`ssh`) | NETCONF / RESTCONF (`netconf`, `restconf`) |
| --- | --- | --- |
| `cisco` (IOS, IOS-XE) | yes: reads the full configuration, including the protocols in [Protocols read from configuration](risk-matrix.md#protocols-read-from-configuration) | yes, where the device offers standard YANG models |
| `linux` | yes, with a non-root account: OS release, OpenSSH and OpenSSL package versions, listening TCP ports, Secure Boot state. `sshd` configuration needs root and is not read (see [Linux login](#linux-login)) | not applicable |
| `juniper`, `arista`, `paloalto`, `fortinet` | no collector. The host gets a note such as "No collector registered for vendor 'juniper'" and the CLI is not run | yes, where the device offers standard YANG models. Not yet tested on these vendors' devices |
| Other makers (HPE, Aruba, Dell, Extreme, F5, Check Point, Huawei, Nokia) | no | yes, where the device offers standard YANG models |
| BMCs (Redfish) | no | not applicable: use `redfish` |

Without a login the probes (`ssh_probe`, `tls_probe`, `ikev2`) still work for every vendor.
Only the Cisco CLI reads a device's own configuration in full. A Linux login reads a fixed set
of facts (below); the other vendors are graded from the wire and from the vendor's rules, with
a coverage gap that says so.

### Linux login

`ssh` with a Linux host uses the account you supply, which should be a normal, non-root user.
Only these commands run, each exactly as written (the list is `READ_ONLY_LINUX_COMMANDS` in
`core/allowlist.py`):

| Command | Used for |
| --- | --- |
| `cat /etc/os-release` | Distribution name |
| `dpkg-query -W openssh-server openssl` (Debian, Ubuntu) or `rpm -q openssh-server openssl` (RHEL family) | Package versions. Distributions backport security fixes, so the package build matters more than the upstream number |
| `openssl version` | The OpenSSL runtime |
| `ss -tln` | Listening TCP ports, addresses and ports only |
| `mokutil --sb-state` | Secure Boot state. Unknown when `mokutil` is missing or the state is unreadable |
| `hostname` | Hostname |

Output is size-capped and parsed with fixed patterns. A command that fails leaves its field
empty and says so; it never reads as "not configured". The host key is accepted without
checking, as with the other login collectors (see [Security](security.md)). The login is
attempted once: a refusal is reported and not retried (see
[Login safeguards](configuration.md#login-safeguards)).

NETCONF and RESTCONF read standard YANG data: ietf-system, ietf-keystore and
ietf-crypto-types (certificates), ietf-netconf-server / ietf-restconf-server
with the ietf-ssh-server and ietf-tls-server groupings (algorithms, TLS
versions, cipher suites), openconfig-system, openconfig-platform (the chassis
gives the model and serial number; its software version gives the OS name and
version, which a Cisco device sends as a whole banner and the collector splits),
openconfig-lldp and ieee802-dot1ab-lldp. From `openconfig-system` and
`ietf-system` only the host name is requested (`config` and `state`, or the
`hostname` leaf): the whole containers also carry local user accounts with
password hashes and the process table. Which of these a device implements
varies a lot: a Catalyst 9200CX advertised only the OpenConfig modules, so NETCONF
and RESTCONF gave it identity (host name, model, serial, OS) but no algorithms or
certificates, and `ssh_probe` and `tls_probe` supply those. Extraction matches the standard leaf names anywhere in the
tree, so vendor models that reuse them are understood too. NETCONF uses the
same host key trust as the CLI collector (unknown keys accepted, as on lab
devices). Device XML with a DTD or entity declarations is refused, and
documents are capped at 8 MiB. `NETPQC_DEVICE_NETCONF_*` / `NETPQC_DEVICE_RESTCONF_*`
credentials are used when the vendor is unknown.

TLS probing notes: port 22 is covered by `ssh_probe`, not TLS. The group list
comes from `standards/catalog.yaml`; the hybrid groups registered with IANA are
X25519MLKEM768 (0x11EC), SecP256r1MLKEM768 (0x11EB) and SecP384r1MLKEM1024
(0x11ED). "SecP384r1MLKEM768" does not exist. The pre-standard
X25519Kyber768Draft00 (0x6399) is probed as well. A closed port costs one
connection attempt. DNS-name targets are probed with SNI.

Certificate chain: the one full handshake also reads every certificate the server sent,
leaf first, through the local OpenSSL (so TLS 1.3, which encrypts the chain, works too).
The scanner holds no trust store and never fetches issuer certificates (no AIA), so the
result describes the chain as sent, never whether it is trusted: `self_signed` (one
self-signed certificate), `leaf_only` (the issuing CA was not sent), `partial` (CA
certificates sent, root not), `complete` (root included) or `not_visible` (the OpenSSL
could not show the chain; only the leaf was read). Each CA certificate is rated in
`cert_key` on its key and its signature, except a root, whose self-signature is not rated.
A P-256 issuing CA therefore lowers the rating of a P-384 endpoint, and the pillar note says
that replacing the endpoint certificate does not fix it: the CA operator has to reissue the
CA. Self-signed device certificates add nothing beyond the leaf. Captures recorded before
the chain was read replay as `not_visible`.

Cipher suite enumeration: for TLS 1.3 and TLS 1.2 the prober offers the suites it knows
(TLS 1.3: AES-256-GCM, AES-128-GCM, ChaCha20, AES-128-CCM; TLS 1.2: ECDHE, DHE and static RSA
suites with AES-GCM, AES-CBC, ChaCha20 and 3DES, at most 40 per version), records the server's
pick, removes it and asks again until the server refuses. The result is
`cipher_suites` per version in the order the server chose, so a compliant suite cannot hide
weaker ones. Suites the prober never offers (ARIA, CAMELLIA, CCM) are not listed. The lists were
checked against `nmap --script ssl-enum-ciphers` on a real device and on the lab servers.

Probe failures: when a host returns nothing, the failure says why per port (for example
`443: OSError: Host is down`, `No SSH server answered: ConnectionRefusedError (Connection
refused)`), so a timeout, a refusal and a routing failure can be told apart. On macOS,
"No route to host" for an address that answers ping can be the Local Network privacy setting
for the app that launched the server (Terminal, iTerm, an IDE); the host error then adds a
hint to allow it under System Settings, Privacy and Security, Local Network.

LLDP crawl guards: the crawl needs `lldp_crawl` plus a neighbor source (`ssh`,
`snmp`, `netconf` or `restconf`). Neighbors are added only if their management
IP is inside `crawl_allowlist`, or, if none is given, inside the request's CIDR
targets (single IPs and DNS names never widen the scope). `lldp_max_depth`
(1 to 3, default 1) limits the hops from a seed, and the scan never exceeds
1024 hosts. Loopback, link-local and multicast addresses are never crawled.
Crawled hosts get `discovered_via: "lldp:<parent>"` and their depth.

CT logs: only for DNS-name targets, only with `NETPQC_ALLOW_CT_LOOKUPS=true`.
Wildcard, expired and soon-expiring (30 days) certificates are flagged, and the
newest certificates are fetched so their keys can be rated when the host itself
was not probed. Names found in CT logs are recorded, never scanned.

| Variable | Default | Meaning |
| --- | --- | --- |
| `NETPQC_TLS_PROBE_PORTS` | `443,8443,6443,9443` | Ports for `tls_probe` |
| `NETPQC_NETCONF_PORT` | 830 | |
| `NETPQC_RESTCONF_PORT` | 443 | |
| `NETPQC_RESTCONF_VERIFY_TLS` | `true` | Set `false` for self-signed lab devices |
| `NETPQC_ALLOW_CT_LOOKUPS` | `false` | Allow `ct_logs` (contacts crt.sh) |
| `NETPQC_IKE_PORTS` | `500,4500` | Ports for `ikev2`; 4500 uses the RFC 3948 non-ESP marker |
| `NETPQC_IKE_TIMEOUT` | 3 | Seconds per UDP receive (one retransmission) |
| `NETPQC_IKE_MAX_EXCHANGES` | 64 | IKE_SA_INIT requests per host (1 to 256) |
| `NETPQC_REDFISH_PORTS` | `443,8443` | |
| `NETPQC_REDFISH_VERIFY_TLS` | `true` | Credentials are not sent over unverified TLS |
| `NETPQC_REDFISH_CA_FILE` | | CA (or pinned self-signed certificate) for BMCs |

Credential-less methods run live even when no device credentials exist; a
scan whose methods all need credentials still falls back to mock data.

IKEv2 probing: the first exchange offers every catalog transform, with and
without an ML-KEM additional key exchange (RFC 9370), and records the
responder's choice, KE payload size, vendor IDs and notifications (fragmentation,
intermediate exchange, USE_PPK, signature hashes). Then each group, ML-KEM
option and transform is offered alone with a KE payload for a *different*
group: a responder that accepts answers INVALID_KE_PAYLOAD, one that refuses
answers NO_PROPOSAL_CHOSEN. Neither creates a half-open IKE SA, and the
weakest accepted group is known even when the preferred proposal was refused.
Limits: gateways that only answer configured peers stay silent or refuse
everything (rated `NOT_APPLICABLE`, which is not proof that IPsec is absent);
an IKE_SA_INIT with an ML-KEM KE payload exceeds 1500 bytes and may be lost to
fragmentation; rate limits can cut enumeration short (noted on the host).

Redfish: without credentials only the public service root (vendor, product,
Redfish version) is read. With `NETPQC_DEVICE_REDFISH_USERNAME` / `_PASSWORD`
(or keyring entries `redfish@<address>` / `redfish`) netpqc reads
CertificateService / CertificateLocations, each Manager's NetworkProtocol and
SecurityPolicy, and HPE iLO's SecurityService. It follows only `/redfish/v1/`
links from the service itself, at most 64 documents per BMC, without
redirects. The BMC's HTTPS certificate is rated in `cert_key`; a factory
default self-signed RSA-2048 certificate is exposed under CNSA 2.0. Enabled
IPMI over LAN, Telnet, HTTP, SNMPv1/v2c and weak SNMPv3 protocols lower the
overall rating (management protocols), and cipher / MAC allow lists in the
security policy are rated with the symmetric ciphers.

### IPAM targets (NetBox, Nautobot)

**Connecting.** In the dashboard, **Connect IPAM** takes the IPAM type (NetBox or
Nautobot), its address (`netbox.example.net`, `10.0.0.5:8443` or a full URL;
`https://` is assumed) and a read-only API token. It tests the token with a
one-device query and reports the device count, so a wrong address, a rejected
token or a certificate problem is shown immediately. "Advanced" turns off TLS
verification (self-signed lab servers) or allows plain `http://` (the token is
then sent in clear text; a bare address then means `http://`). `NETPQC_IPAM_CA_FILE` is used
for verification. The connection lives in the server's memory only: it is
forgotten when the server stops, so for a permanent setup use the environment
variables below. The API behind it:

```
curl -X PUT http://127.0.0.1:8000/ipam/netbox -H "X-API-Key: $NETPQC_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"url": "netbox.example.net", "token": "<read-only token>"}'   # tests, then stores
curl -H "X-API-Key: $NETPQC_API_KEY" http://127.0.0.1:8000/ipam      # no tokens in the answer
curl -X DELETE -H "X-API-Key: $NETPQC_API_KEY" http://127.0.0.1:8000/ipam/netbox
```

A rejected token or unreachable server is `502` (nothing is stored), an invalid
address is `400`. A connection made here replaces the environment's for that
kind until you disconnect; environment connections are listed (`origin:
"environment"`) but cannot be removed from the dashboard.

**Pulling hosts into a scan.** **New Scan** has a "Pull hosts from IPAM" section
once an IPAM is connected (otherwise it links to Connect IPAM). Add filters (site,
device role, tag, tenant or platform), then **Pull hosts**: the matching devices'
addresses are added to the Targets box, with a summary of devices matched,
added, already listed and skipped. Edit the list, tick the discovery methods and
launch as usual: pulled hosts keep their DCIM metadata, vendor and the auto
methods below (`ikev2` for firewalls, `redfish` only for BMCs), and hosts you type
by hand do not.

With `NETPQC_NETBOX_URL` and `NETPQC_NETBOX_TOKEN` (or the `NAUTOBOT`
variables), `POST /scans/ipam-sync` reads `/api/dcim/devices/` filtered by
`site`, `tenant`, `role`, `platform`, `tag` (at least one) and `status`
(default `active`), and scans each device's primary IP. Devices without one
are looked up in `/api/ipam/ip-addresses/` (active, non-VIP, IPv4 first);
`prefer_oob` scans the OOB IP instead and `include_oob_targets` adds it.
Values are NetBox slugs, or Nautobot names (`site` becomes `location`).

Each target keeps its DCIM metadata (`inventory`: manufacturer, platform,
role, site, rack, tenant, tags), shown in `GET /scans/{id}` and reports, and
gets `discovered_via: "ipam:netbox"`. The manufacturer or platform sets the
vendor hint. With `auto_methods` (default), firewall / VPN / SD-WAN roles or
tags add `ikev2`, and OOB addresses or BMC roles (iDRAC, iLO, ...) are scanned
with `redfish` only, so device credentials are never tried on a BMC.

```
curl -X POST http://127.0.0.1:8000/scans/ipam-sync \
  -H "X-API-Key: $NETPQC_API_KEY" -H "Content-Type: application/json" \
  -d '{"site": ["dc1"], "role": ["router", "firewall"], "eval_standard": "CNSA_2_0",
       "dry_run": true}'
```

`dry_run` returns the staged targets (`200`); otherwise the scan is started
(`202`, with `scan`). A missing IPAM configuration is `400`, an IPAM error
`502`, and no usable device `404`. Only `GET` requests are made; pagination
links are re-anchored to the configured URL so the token never goes to
another host, `http://` URLs are refused unless `NETPQC_IPAM_ALLOW_HTTP=true`,
and error messages never contain the token. NetBox v2 tokens (`nbt_...`) are
sent as `Bearer`. At most 256 devices are staged per sync.
