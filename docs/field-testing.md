# Field testing on real equipment

netpqc 0.1 has been built and tested mostly against recorded output, lab containers and
fake sessions. This page is for the first people to run it on real network gear. It tells you
how to do that without causing an incident, what has never been checked on hardware, and
how to send back what you find without leaking your network.

## Before the first scan

1. **Get written permission** for every address you will scan. The scan contacts each one,
   and a login attempt on a device you do not own is illegal in most places even when read-only.
2. **Tell whoever watches the network.** `ikev2` can look like IKE scanning to a firewall or
   IDS, and a probe of every TLS group and cipher suite opens many short connections.
3. **Use a dedicated read-only account** for any login, one that people do not also use.
   A refused login counts toward a lockout, and with TACACS+, RADIUS or a directory it counts
   against the account on every device. Find out the lockout threshold first. netpqc tries
   a login once and stops after three refusals in a row (see
   [Login safeguards](configuration.md#login-safeguards)), but it cannot know your threshold.
4. **Start small.** One host, then a handful, then a range. Keep the first runs on gear where
   a slow or confused device does no harm.
5. **Lower the concurrency.** The default is 50 hosts at once. For a first run use
   `NETPQC_MAX_CONCURRENCY=5` in `.env`.

## Stage 1: probes only, no credentials

Probes send no login. Name the methods explicitly, because the command line default is `ssh`,
which does log in:

```bash
./netpqc scan 192.0.2.10 -m ssh_probe -m tls_probe --eval-standard CNSA_2_0 --format html -o first.html
```

Replace `192.0.2.10` with one of your hosts. Open `first.html` and check:

- Is the vendor right, and is the host listed as identified?
- Do the SSH key exchange, host key and TLS results match what you know the device does?
  (`ssh -vv` or `openssl s_client` on the same host is a good cross-check.)
- Does the coverage line say **wire-graded**? That is correct without a login.

Then widen to a small range, and add `-m ikev2` only after you have told the firewall team.
`netpqc report N --format html -o again.html` re-renders a stored scan and contacts nothing.

## Stage 2: one host with a login

Put the account in your environment, not in a file you will share:

```bash
export NETPQC_DEVICE_USERNAME=netpqc-ro
export NETPQC_DEVICE_PASSWORD='...'
./netpqc scan 192.0.2.10 -m ssh_probe -m tls_probe -m ssh --vendor-hint 192.0.2.10=cisco
```

Use `linux` for a Linux host, with a non-root account. Other vendors have no CLI collector
in 0.1; use `-m netconf` or `-m restconf` where the device offers them (see
[Vendor coverage](vendors.md)).

What you should see:

- **A good login** raises the coverage to **config-graded** (Cisco) and lists settings read
  from the device.
- **A refused login** says `Login failed` in the host's notes and coverage. It is tried once,
  not retried for 30 minutes, and not sent to a fourth host after three refusals in a row.
  Fix the account, then restart the server or change the credential to scan again.
- **A timeout or unreachable host** is not a refusal and does not count toward those limits.

## What has not been checked on hardware

Please look hardest at these, and say so in your report if one misbehaves:

| Area | State in 0.1 |
| --- | --- |
| Cisco IOS and IOS-XE CLI collector | Built from Cisco documentation and sample output, then run against a live virtual Catalyst 9000 (IOS-XE 17.15.01) and a physical Catalyst 9200CX (IOS-XE 26.02.01), both with password login: platform facts, SNMP and TACACS+ settings, the trust anchor and boot measurements, and the single-attempt login matched the devices. **Not yet seen**: other Catalyst families and older IOS, the enable-secret refusal, and any hardware where Secure Boot can be read directly. Please report the device model and software version with anything odd. |
| Linux login collector | Run on one live host (ZimaOS, non-root). Other distributions and package managers are untested. |
| NETCONF and RESTCONF | Run against one live Catalyst 9200CX (IOS-XE 26.02.01, self-signed HTTPS certificate, so `NETPQC_RESTCONF_VERIFY_TLS=false`): both log in and return the host name, model, serial and OS version. That switch implements no YANG model with SSH or TLS algorithms or certificates, so those paths (keystore, `ietf-netconf-server`, `ietf-restconf-server`) are still tested with fake sessions only. |
| Redfish (BMCs) | Tested with fake responses only, including the refused-login path. |
| SNMP detection and LLDP/CDP crawl | Tested with fake responses only. |
| IKEv2 probe | Tested against a local responder. Real VPN gateways may rate-limit or log it. |
| Juniper, Arista, Palo Alto, Fortinet rules | Written from vendor documentation, never checked on hardware. |
| Dashboard login forms (per-host logins) | The script is syntax-checked and its server side is tested, but it has not been driven in a browser. |
| Windows launcher | Exists, has not been run on Windows. |
| Hosts with only old algorithms | The probes can read servers that offer weak or legacy algorithms, but few have been tried. |

## Sending back results

A report contains your **IP addresses and host names, SSH and TLS banners, host key
fingerprints, certificate subjects and issuers, the algorithms each host accepts**, and
(for logins) settings read from device configuration. By design it never contains a password,
key or secret, but check anyway before you send it.

The most useful things to send, in order:

1. What you ran: the command, the methods, the vendor and software version of the device.
2. What you expected versus what netpqc said, for the specific finding that looks wrong.
3. The host's `coverage` gaps and `notes` (in the JSON report, `hosts[].coverage` and
   `hosts[].notes`).
4. For a wrong or missing result, the probe transcript for that host (HTML report, host
   drill-down).

To share a full report, replace the addresses first, for example with
`sed -E 's/\b[0-9]{1,3}(\.[0-9]{1,3}){3}\b/x.x.x.x/g' report.json > report-redacted.json`,
and read through it for host names and certificate names that identify you. Do not send the
`netpqc.db` file or your `.env`.

Open an issue on the repository, using the field test report template.
