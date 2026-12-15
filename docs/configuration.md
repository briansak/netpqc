# Configuration

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `NETPQC_DATABASE_URL` | `sqlite:///./netpqc.db` | SQLAlchemy database URL |
| `NETPQC_API_KEYS` | unset (auth disabled) | Comma-separated API keys, 16+ characters each |
| `NETPQC_LOCAL_ONLY` | unset | `1` makes the app refuse non-loopback `Host` headers and cross-origin requests; set by `netpqc serve --no-auth` (see [Run the API](api.md#run-the-api)) |

Postgres example: `postgresql+psycopg://user:pass@localhost/netpqc`

## Configuration file

Copy `.env.example` to `.env` (gitignored) or export the variables in your
shell. The `./netpqc` launcher reads the `NETPQC_*` lines of `.env` (empty values are
skipped; variables already set in the shell win). netpqc itself only reads the process
environment, so when you start it any other way, use your shell,
`uvicorn --env-file .env`, or your process manager.

## Device credentials

Providers are tried in the order given by `NETPQC_CREDENTIAL_PROVIDERS`
(default `env,keyring`). The first one with credentials for a host wins.

Environment variables (development, CI):

```
export NETPQC_DEVICE_USERNAME=netpqc-ro
export NETPQC_DEVICE_PASSWORD='...'
export NETPQC_DEVICE_ENABLE_SECRET='...'        # optional
export NETPQC_DEVICE_CISCO_USERNAME=...         # optional per-vendor override (any vendor name works)
```

SSH key (PKI) login instead of, or next to, a password. When a key is given, only the key
is offered; the password is not sent as a second try (see [Login safeguards](#login-safeguards)):

```
export NETPQC_DEVICE_USERNAME=netpqc-ro
export NETPQC_DEVICE_PRIVATE_KEY_FILE=~/.ssh/netpqc_ed25519   # RSA, ECDSA or Ed25519
export NETPQC_DEVICE_KEY_PASSPHRASE='...'                     # if the key is encrypted
export NETPQC_DEVICE_CERTIFICATE_FILE=~/.ssh/netpqc_ed25519-cert.pub  # optional CA-signed user certificate
```

A key login works for `ssh` and `netconf`; `restconf` needs a password. Only the
key you supply is offered: `~/.ssh` and the SSH agent are never searched.

**Per scan, from the dashboard.** Tick **Authenticated SSH** (or Model-driven) in
**New scan** and a **Device login** section appears. Authenticated SSH runs the CLI
collector: Cisco IOS and IOS-XE, and Linux with a non-root account (see [Linux login](discovery.md#linux-login)).
For other vendors use Model-driven (NETCONF and RESTCONF), see [Which vendors can be logged into](discovery.md#which-vendors-can-be-logged-into). Use the server's credentials
(the default), a username and password, or a username and an SSH private key,
pasted or loaded from a file, with an optional passphrase and OpenSSH user
certificate. The key is checked before the scan starts (wrong passphrase, not a
key, certificate that is not a certificate). The login applies to every host in
that scan, is held in memory while it runs, and is never stored, logged, returned
by the API or kept in the browser after launch. Re-scanning a single host from
the report uses the server's credentials. The same login is the optional `login`
object of `POST /scan` (see [Server and API](api.md#run-the-api)).

**A different login for some hosts.** A host, or a range, may have its own account. Under
the device login, click **Add a login for a host or range** and enter the address or CIDR
range, a username, and a password or key. The most specific entry wins: a host beats a /24,
which beats a /16. Every other host uses the login above, or the server's credentials if you
chose those. Each entry must fall inside the scan's targets (or its LLDP crawl allowlist), so
an entry that would never be used is refused instead of ignored. These logins are held in
memory like the scan login and are never stored or shown again. They are never sent to a BMC
(`redfish` has its own credentials), and the probes need no login at all. The API field is
`host_logins` (see [Server and API](api.md#run-the-api)).

OS keychain via python-keyring (recommended on a workstation). Entries live
under the service `netpqc`, keyed `<scope>:username`, `<scope>:password` and
`<scope>:enable_secret`. Scopes are tried in order: the host address, the
vendor, then `default`:

```
keyring set netpqc default:username
keyring set netpqc default:password
keyring set netpqc 10.0.0.1:password            # optional host-specific override
```

HashiCorp Vault is planned; implement `CredentialProvider` in
`src/netpqc/core/vault.py` and register it there.

If no provider has credentials, scans fall back to mock data. The scan's
`collection_mode` (`live` or `mock`) and each snapshot's notes say which was used.

## Discovery and throttling

For each host the orchestrator (`src/netpqc/discovery/`):

1. Picks the vendor from `vendor_hints`, otherwise auto-detects it (see [Vendor
   coverage](vendors.md): SNMP sysObjectID and sysDescr with the `snmp` extra, the SSH banner,
   a TLS certificate). Only a few banners name the maker, so give hints for
   vendors that are not detected.
2. Gets credentials from the provider chain and runs that vendor's collector.
3. Records CDP and LLDP neighbors (`show cdp neighbors detail`,
   `show lldp neighbors detail`, plus SNMP cdpCacheTable when available) on the
   snapshot. Neighbors are scanned only when the scan enables `lldp_crawl` (see
   [Discovery methods](discovery.md)).

That is the default `ssh` method. Other methods are described in [Discovery methods](discovery.md).

Throttling defaults, all configurable through the environment:

| Variable | Default | Meaning |
| --- | --- | --- |
| `NETPQC_MAX_CONCURRENCY` | 50 | Hosts collected at once (hard maximum 50) |
| `NETPQC_CONNECT_TIMEOUT` | 5 s | TCP/SSH connect and login |
| `NETPQC_COMMAND_TIMEOUT` | 30 s | Each device command |
| `NETPQC_HOST_TIMEOUT` | 600 s | Whole host, as a safety net |

### Login safeguards

A refused login counts toward a lockout on the device, and with TACACS+, RADIUS or a
directory it counts against the account on every device at once. A wrong shared password
sent to 200 hosts would be 200 failures. So device logins are limited, for every
authenticated method (`ssh`, `netconf`, `restconf`, `redfish`):

- **One attempt per login.** A login offers one authentication method: the key when there
  is one, otherwise the password. A refusal is reported as `Login failed` and is not retried.
  The Cisco enable secret is also tried once.
- **A refused login is remembered.** The same username and secrets are not sent to that
  host again for `NETPQC_AUTH_FAILURE_HOLD` minutes, by any method or in any later scan.
  The report says the login was refused rather than that none was used. A changed password
  or key counts as a new login. To clear the hold early, restart the server.
- **A circuit breaker across hosts.** After `NETPQC_AUTH_MAX_FAILURES` refusals in a row
  the same login is sent to no more hosts for the hold period. One accepted login resets
  the count.
- **A new login is proven first.** Until one host accepts a login, hosts get it one at a
  time, so a wrong password cannot reach many hosts at once.
- **A cap on logins in flight**, `NETPQC_MAX_LOGINS`, whatever the concurrency is.

| Variable | Default | Meaning |
| --- | --- | --- |
| `NETPQC_AUTH_MAX_FAILURES` | 3 | Refusals in a row before the login is sent nowhere else |
| `NETPQC_AUTH_FAILURE_HOLD` | 30 min | How long a refused login is not retried |
| `NETPQC_MAX_LOGINS` | 4 | Logins in flight at once |

These limits count refusals the device sends back. A timeout or an unreachable host is
not a refusal and is not counted. Probes (`ssh_probe`, `tls_probe`) send no credentials and
are not limited by this. The guard lives in the server process, so a restart clears it, and
two servers do not share it. It does not know about an account's lockout threshold on the
device: check that threshold before a first scan, and use an account that is not also
used by people.

Lower the concurrency on networks with slow devices or a shared AAA server,
since every host means one login. A host that fails (no vendor, no credentials,
login error, timeout) gets two `unknown` findings and the scan continues.

The Netmiko session uses the same values: TCP connect, SSH banner and
authentication are each bounded by the connect timeout; every read, blocking
channel call and session lock wait by the command timeout. Netmiko's larger
defaults (up to 100 s) are not used. A warning is logged if the host timeout is
below the collector's own worst case (3 x connect + every allowlisted command x
command timeout: 13 commands, 405 s with the defaults).

Known limitation: Python threads cannot be killed. When a host hits
`NETPQC_HOST_TIMEOUT` it is reported as failed right away and its SSH session
is closed (`BaseCollector.abort()`), so the worker thread ends within about
one command timeout instead of running through the remaining commands. The
scan itself is marked completed only after that thread has ended. A collector
for another vendor that does not implement `abort()` runs until its library's
own timeouts end it.

## Update checks

The dashboard's **Settings > Updates** asks GitHub for the newest release (see
[Updates](dashboard.md#updates)).

| Variable | Default | Meaning |
| --- | --- | --- |
| `NETPQC_UPDATE_CHECK` | `manual` | `manual`: check only when someone clicks **Check for updates**. `auto`: also check when the dashboard opens, at most once a day. `off`: no check and no update; the API answers `403` |
| `NETPQC_UPDATE_REPO` | `briansak/netpqc` | The GitHub `owner/name` to check and update from (for a fork). Only github.com is supported |

A value other than these three stops the server at startup, as a bad `NETPQC_API_KEYS` does.
Behind a proxy, set `HTTPS_PROXY` (and, for git, your usual `http.*` settings); the check and
the update use the same route.

## SNMP (optional)

`./netpqc setup --extras snmp` (or `pip install "netpqc[snmp]"`) adds pysnmp. SNMP is then used for vendor
detection (sysDescr) and the CDP cache table, but only once credentials are
configured; installing the extra alone changes nothing. The core install and
the test suite do not need it. Only GET and walk requests are sent.

| Variable | Default | Meaning |
| --- | --- | --- |
| `NETPQC_SNMP_VERSION` | `3` | `3` (authPriv, AES-128) or `2c` |
| `NETPQC_SNMP_USERNAME` | | SNMPv3 user; SNMP stays off without it |
| `NETPQC_SNMP_AUTH_KEY` | | SNMPv3 authentication passphrase |
| `NETPQC_SNMP_PRIV_KEY` | | SNMPv3 privacy passphrase |
| `NETPQC_SNMP_AUTH_PROTOCOL` | `sha` | `sha` or `sha256` |
| `NETPQC_SNMP_COMMUNITY` | | v2c community (cleartext on the wire; lab only) |
| `NETPQC_SNMP_PORT` | 161 | |
| `NETPQC_SNMP_TIMEOUT` | 5 s | Per request, no retries |

**Per scan, from the dashboard.** Tick **Authenticated SNMP** in **New scan** and an
**SNMP login** section appears: use the server's settings (the default), an
**SNMPv2c community**, or an **SNMPv3** user (authPriv: SHA or SHA-256
authentication, AES-128 privacy, passphrases of at least 8 characters). It applies
to every host in that scan, is held in memory while the scan runs and is never
stored, logged or returned; the community string is cleartext on the wire, so use
v2c on lab networks only. The same login is the optional `snmp` object of
`POST /scan` (`{"version": "2c", "community": "..."}` or `{"version": "3",
"username": "...", "auth_protocol": "sha", "auth_key": "...", "priv_key": "..."}`);
it answers `400` if pysnmp is not installed. Port and timeout still come from
`NETPQC_SNMP_PORT` and `NETPQC_SNMP_TIMEOUT`.

Use a read-only SNMP view. Any SNMP error or timeout reads as "no data": the
host falls back to SSH banner detection and CLI CDP output and is never failed
because of SNMP. If the credentials are set but pysnmp is missing, a warning is
logged and SNMP stays off. To use another SNMP library, implement the
`SnmpClient` protocol in `discovery/fingerprint.py` and pass it to
`DiscoveryOrchestrator(snmp=...)`.
