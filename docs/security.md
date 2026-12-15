# Security and authorized use

## Authorized use

- **Only scan equipment you own or have explicit written permission to assess.**
  Logging in to network devices without authorization is illegal in most
  jurisdictions, even with read-only commands.
- **Use `netpqc serve`, or set `NETPQC_API_KEYS`.** `netpqc serve` generates a
  key for you (`netpqc serve --no-auth` skips it on loopback only). Running
  `uvicorn` without keys leaves the API unauthenticated: anyone who
  can reach it can start scans against any address and read the results. Even
  with keys, every key holder can see every scan (per-user authorization via
  OIDC is a TODO). Run it on localhost or an isolated lab network only, and put
  TLS in front of it if the key crosses a network.
- **Only put authorized inventory in `targets`.** The API logs in to whatever
  addresses it is given, and `vendor_hints` do not limit that.
- **Use a dedicated read-only device account.** netpqc only sends commands on
  the allowlist in `src/netpqc/core/allowlist.py` (Cisco `show` commands, plus
  Netmiko's session setup (`terminal width 511`, `terminal length 0`), which
  affects only that SSH session). The account should not be able to change
  configuration either.
- **A login for a range goes to every host in it.** With `host_logins`, each entry's
  password or key is sent to every host in that address range the scan contacts, including
  neighbors an LLDP crawl finds inside it. Keep ranges as tight as the accounts allow, and
  prefer a single address when only one host has the account. An entry that overlaps none of
  the scan's targets is refused, and it is never used for a BMC.
- **Use a non-root account for Linux hosts.** The Linux login runs the fixed
  commands listed in [Linux login](discovery.md#linux-login): package queries,
  `ss -tln`, `mokutil --sb-state` and similar. None needs root, so a normal user
  is the right account, and `sshd` configuration is deliberately not read.
- **Logins are limited so a scan does not lock accounts out.** One attempt per login, no
  repeat against a host that refused it, a stop after three refusals in a row, and a cap
  on logins in flight. See [Login safeguards](configuration.md#login-safeguards). Check the
  device's lockout threshold first, and use an account people do not share.
- Credentials are never written to the database, snapshots, logs or API
  responses, and error messages are redacted before they are stored.
- **Probes and crawls contact hosts too.** `ssh_probe` and `tls_probe` open TCP
  connections (port 22 and the TLS ports) without credentials; `netconf` and
  `restconf` log in with the read-only account and send only `<get>` /
  `<get-config>` and HTTP `GET` (`core/allowlist.py`). `lldp_crawl` adds
  neighbors to the scan, but only inside the crawl allowlist and depth limit,
  so keep that allowlist to networks you are authorized to scan.
- **`ct_logs` sends your domain names to a third party** (crt.sh). It is off
  unless `NETPQC_ALLOW_CT_LOOKUPS=true`.
- **The Updates dialog contacts GitHub, and an update replaces the code the server runs.**
  A check sends one request for the project's tag list (nothing about scans or devices) and
  runs only when someone clicks it, or daily with `NETPQC_UPDATE_CHECK=auto`. An update is
  limited to a git checkout, to the tag the server's own check found (the request names no
  version), to `https://github.com/<repo>.git` with no stored credentials, to a fast-forward
  (local commits and edits stop it), and to a release whose `pyproject.toml` names the tag's
  version. It needs an API key or `--no-auth` (loopback only) and no scan running. A tag is
  not signed, so this trusts the GitHub repository as `git pull` does. Turn it all off with
  `NETPQC_UPDATE_CHECK=off`, for example on a server that is updated by a deployment process.
- **`ikev2` sends IKE_SA_INIT requests** (up to `NETPQC_IKE_MAX_EXCHANGES` per
  host) to UDP 500/4500. VPN gateways log these, and IDS/IPS may flag them as
  IKE scanning: tell the firewall team before you run it.
- **`redfish` logs in to BMCs** with `NETPQC_DEVICE_REDFISH_*` only, sends only
  `GET`, and sends credentials only over verified TLS.
- **Pulling hosts from an IPAM adds every matching device.** The dashboard's
  "Pull hosts" button, `POST /scans/ipam-sync` and `netpqc scan --netbox-*` turn
  DCIM filters into targets; review the pulled targets (or use `dry_run` /
  `--dry-run`) before launching, and keep the filters to authorized inventory.
- **An IPAM token is a credential.** Connect IPAM with a read-only API token.
  Tokens entered in the dashboard stay in the server's memory (never on disk or
  in the database, never returned by the API) and are sent only to the address
  you gave, as a `GET`-only client.

## API authentication

The easiest way is `netpqc serve` (see [Run the API](api.md#run-the-api)): it
generates a key, starts the server with it and signs your browser in. To manage
the key yourself, generate one and export it before starting the API. (For a
local-only session with no key at all, see `netpqc serve --no-auth` under
[Run the API](api.md#run-the-api).)

```
export NETPQC_API_KEYS="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
```

Every route except `/health` and the dashboard page (`/`, the browser view of
`/scans/{id}` and `/ui/static/*`, which hold no data) then needs the header `X-API-Key: <key>`; anything else
gets `401`. Several comma-separated keys are accepted, so a key
can be rotated without downtime. Keys shorter than 16 characters stop startup.
Keys are compared in constant time and never logged. The interactive docs
(`/docs`) stay reachable and have an "Authorize" button for the key.
