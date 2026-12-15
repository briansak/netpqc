# Server, API and database

## Run the API

Bind to localhost (the default) unless you are on an isolated lab network; see
the [security notice](security.md).

```
netpqc serve                      # http://127.0.0.1:8000, opens your browser
netpqc serve --port 9000 --no-browser
```

`netpqc serve` needs no manual key setup. If `NETPQC_API_KEYS` is unset it
generates a random key for this run (the server keeps nothing on disk), starts
the API with it and opens the dashboard already signed in. It also prints the
sign-in link and the key (for `X-API-Key` in scripts):

```
NetPQC dashboard: http://127.0.0.1:8000/#key=...
```

The key travels in the URL fragment (`#key=`). Browsers never send fragments
to the server, so it is not in access logs or `Referer` headers; the dashboard
script keeps it in `sessionStorage` for that tab and removes it from the address
bar. A generated key changes on every start; set `NETPQC_API_KEYS` to use your
own and keep it across restarts (the first configured key is used for the
link). Anyone who sees the link in your terminal or shell history can use the
key, so treat it like a password. Binding to a non-loopback `--host` prints a
warning because the key and the dashboard are then served over clear text.

**Running without a key.** For a purely local session on your own workstation,
`netpqc serve --no-auth` skips the key; the dashboard opens at
`http://127.0.0.1:8000/` with no sign-in step:

```
netpqc serve --no-auth
```

- It is refused (exit 2) unless `--host` is a loopback address (`127.0.0.1`,
  `::1`, `localhost`), so it can never be exposed to the network by accident.
- It ignores `NETPQC_API_KEYS` for that run and sets `NETPQC_LOCAL_ONLY=1`. The
  app then answers **403** to any request whose `Host` header is not a loopback
  name (DNS rebinding) and to any request carrying an `Origin` header that is not
  the server's own address (a web page you visit sending requests to
  `127.0.0.1`). The dashboard and tools such as `curl`, which send a loopback `Host`
  and no cross-site `Origin`, work as usual.
- What it does **not** stop: other users and programs on the same machine can
  call an unauthenticated API, and through it launch scans with the device
  credentials that netpqc can read (environment or keychain). On a shared
  machine or server, use a key instead.
- You can get the same guard under uvicorn with `NETPQC_LOCAL_ONLY=1 uvicorn
  netpqc.api.main:app --host 127.0.0.1`. If keys are configured, the guard and
  the key both apply.

To run it yourself (for example under a process manager), start uvicorn directly
with keys set:

```
uvicorn netpqc.api.main:app --reload
```

```
curl http://127.0.0.1:8000/health
curl -X POST http://127.0.0.1:8000/scan \
  -H "X-API-Key: $NETPQC_API_KEY" -H "Content-Type: application/json" \
  -d '{"targets": ["192.0.2.0/30"], "vendor_hints": {"192.0.2.0/30": "cisco"}}'
curl -X POST http://127.0.0.1:8000/scan \
  -H "X-API-Key: $NETPQC_API_KEY" -H "Content-Type: application/json" \
  -d '{"targets": ["192.0.2.1", "example.internal", "198.51.100.0/24",
                   {"target": "192.0.2.9", "vendor": "cisco", "discovery_methods": ["ssh"]}],
       "discovery_methods": ["ssh", "ssh_probe", "tls_probe", "netconf", "restconf", "snmp", "lldp_crawl"],
       "lldp_max_depth": 1, "eval_standard": "CNSA_2_0"}'
curl -H "X-API-Key: $NETPQC_API_KEY" http://127.0.0.1:8000/scans
curl -H "X-API-Key: $NETPQC_API_KEY" http://127.0.0.1:8000/scans/1
curl -H "X-API-Key: $NETPQC_API_KEY" http://127.0.0.1:8000/scans/1/report
curl -H "X-API-Key: $NETPQC_API_KEY" -OJ "http://127.0.0.1:8000/scans/1/report?format=csv"
curl -H "X-API-Key: $NETPQC_API_KEY" -OJ "http://127.0.0.1:8000/scans/1/report?format=cbom"
```

(`NETPQC_API_KEY` here is one of the keys from `NETPQC_API_KEYS`; drop the
header if authentication is disabled.)

- `POST /scan` validates targets (IPs, CIDRs or fully qualified DNS names, at
  most 1024 hosts after expansion; a target can also be an object with its own
  `vendor` and `discovery_methods`) and optional `vendor_hints`
  (`{ip or cidr: vendor}`, most specific wins). Optional: `discovery_methods`,
  `lldp_max_depth`, `crawl_allowlist`, `eval_standard`, `snmp` (see [SNMP](configuration.md#snmp-optional)) and `login` (a device
  login for this scan only: `{"username": "...", "method": "password",
  "password": "..."}` or `{"username": "...", "method": "key", "private_key":
  "-----BEGIN ...", "passphrase": "...", "certificate": "ssh-ed25519-cert-v01@..."}`;
  it replaces the server's credentials, is kept in memory, never stored or echoed
  back, and a bad key is a `422` without the submitted secrets) and `host_logins` (a list of
  at most 32 `{"target": "192.0.2.10", "login": {...}}` objects, where `target` is an IP, a
  CIDR range or a DNS name and `login` has the same shape as `login`. An entry applies to the
  hosts it matches, the most specific winning, and everything else uses `login` or the
  server's credentials. An entry that overlaps none of the targets or the crawl allowlist, or
  that repeats another entry's target, is a `422`. Handled exactly like `login`). It creates the scan and
  host rows, returns `202` with the scan id, and evaluates the hosts in a
  background task. A crawl without an allowlist or CIDR target is rejected
  with `422`.
- `GET /scans` lists scans, newest first (`limit`, `offset`).
- `GET /scans/{id}` returns the scan with each host's pillar statuses, error
  (if any), and findings. The collected snapshot is stored per host in the
  database (`scan_hosts.snapshot`) but not returned by the API.
- `GET /scans/{id}/report?format=json` (default) returns a fleet summary and
  every host's findings. For each pillar (transport, platform) the summary
  counts hosts by worst status (plus `not_evaluated`) and findings by status
  and by severity, and for each matrix pillar it counts hosts by tier. Each
  host carries `cnsa_approval_status`, the tier per pillar, and the inputs that
  were rated (`ssh_kex_algorithms`, `tls_probed_groups`, `host_key_details`,
  `cert_key_details`, `ike_details`, `management_details`,
  `protocol_versions`), the CSA fields (`hndl_exposure`, `tnfl_exposure`,
  `requires_isolation`, `isolation_reasons`), plus `sources`, `discovered_via`
  and the IPAM `inventory`. `pillar_details` gives every pillar (CNSA approval
  included) with its rated items, notes, remediation, `support` (`enforced`,
  `configurable` or `unsupported`) and `support_groups` (each choice with its
  compliant and non-compliant accepted options); `symmetric` does the same for ciphers
  and MACs, and `support` on the host is the worst of them. `telemetry` gives `telemetry` the
  raw handshake answers: TLS versions, accepted groups, the negotiated
  cipher, `cipher_suites` (every accepted suite per version), the leaf
  certificate per port and the `chain` as sent (`role`, subject, key,
  signature) with its `chain_status`; the SSH banner, offered algorithms in server
  preference order and `host_keys` (`algorithm`, `description`, `fingerprint`
  as `SHA256:...`); the IKE selected proposal and accepted groups; config and
  BMC certificates (expiry, SANs, key, signature). Each TLS, SSH and IKE entry
  has a `transcript`: the probe's exchanges in order, each with `at`, `title`,
  `sent`, `received` and `outcome` (`accepted`, `refused`, `info`, `error`);
  empty for scans made before transcripts were recorded. `evaluated_at` is
  when the host was rated. The summary adds `hndl_exposed_hosts_count`,
  `tnfl_exposed_hosts_count`, `containment_candidates_count` and hosts per tier
  for each threat vector.
- `GET /update` reports the running version and the last check (no network);
  `POST /update/check` asks GitHub for the newest release (an unreachable GitHub is
  reported in the body's `error`, not as an HTTP error); `POST /update/apply`
  fast-forwards a git checkout to the release the last check found, and takes no
  version or URL. `apply` answers `409` when it is not allowed (no newer release
  known, not a git checkout, local changes or commits, a scan running, already updated)
  and `403` when `NETPQC_UPDATE_CHECK=off`. All three need the API key. The new code runs
  after a restart. See [Updates](dashboard.md#updates).
- `POST /scans/ipam-sync` stages NetBox / Nautobot devices as targets; `PUT` /
  `GET` / `DELETE /ipam/{kind}` connect, list and disconnect the IPAM (see
  [IPAM targets](discovery.md#ipam-targets-netbox-nautobot)). Each finding
  includes its evidence, `remediation`, `source`, `matrix_pillar`,
  `threat_vector`, `csa_action_reference` and `finding_code`.
- `GET /scans/{id}/report?format=csv` returns the same findings as a CSV
  download, one row per finding (hosts without findings get one row with empty
  finding columns). The fleet summary is JSON only. Cells that a spreadsheet
  would run as a formula (starting with `=`, `+`, `-`, `@`) are prefixed with
  `'`, because hostnames and evidence come from the devices. Host columns include
  `support` (the worst outcome) and `support_details` (every choice that is not enforced,
  with its fix), so filter on `support_details` for "supported, not enforced".
- `GET /scans/{id}/report?format=cbom` returns a CycloneDX 1.6 CBOM
  (`application/vnd.cyclonedx+json; version=1.6`, `netpqc-scan-{id}.cdx.json`);
  see [NSA CSA PP-26-4956 alignment](csa-alignment.md).
- `GET /scans/{id}/report?format=html` returns the self-contained interactive
  report (`netpqc-scan-{id}.html`); see [Web dashboard and HTML report](dashboard.md).
- `GET /scans/{id}/events` streams live progress as Server-Sent Events.
- `POST /scan` takes an optional `description` (up to 500 characters, no control characters),
  a note to tell scans apart and to group them into an environment later. Every scan summary
  and report carries it as `description` (empty when none). `PATCH /scans/{id}` with
  `{"description": "..."}` changes it; nothing else about a scan can be edited.
- `GET /environments` lists environments (`id`, `name`, `description`, `scan_ids` newest first,
  `host_count`). `POST /environments` creates one from `name` (1 to 64 characters, unique
  ignoring case; `409` when taken) and an optional `description`. `GET` and `DELETE
  /environments/{id}` read and delete one; deleting keeps its scans. `PATCH /environments/{id}`
  renames it or changes its description (`name` and/or `description`; `409` when another
  environment has the name).
- `PUT /environments/{id}/scans/{scan_id}` puts a scan in the environment (a scan in another
  environment moves). `DELETE` on the same path takes it out (`404` when it is not in the
  environment). `POST /scan` accepts `environment_id` to start the scan in one (`404` when there is
  no such environment).
- `GET /environments/{id}/report?format=json|csv|cbom|html` returns the combined report, shaped
  like a scan report, and takes the same formats as a scan's report (`csv`: the first column is
  `environment_id`; `cbom`: CycloneDX 1.6 with the environment in its metadata; `html`: the
  standalone file). `scan.id`
  is the environment's id and `scan.environment_id` says so too. Each host carries `scan_ids`
  (every scan that rated it), `latest_error` (the newest scan's failure, when older data is used)
  and `provenance`: for each part of the host, the `component`, the `scan_id` it came from,
  `observed_at` and `age_days`. `scans` lists the member scans, newest first. Hosts are rated
  from the merged data with the current rules; see [Environments](dashboard.md#environments).

Scan status goes `pending`, `running`, then `completed`. A host that fails gets
`unknown` findings and an error message without failing the scan; `failed` is
reserved for unexpected errors such as a database failure.

Scans run as FastAPI BackgroundTasks inside the API process, so they die with
it: a restart, crash or deploy loses every queued or running scan. At startup
(in the same transaction as the migrations, before requests are served) any
scan still `pending` or `running` is set to `failed` with the error
`interrupted by restart`; hosts it had not reached get the same note. Rerun the
scan. A job queue (ARQ or Celery) will replace BackgroundTasks later. Until
then run exactly one API process (no `--workers N`), since a second worker's
startup would fail the scans the first one is running.

With `NETPQC_USE_MOCK=true` or no credentials, every host is evaluated from the
mock Cisco output in `collectors/_cisco_samples.py`. Otherwise hosts are
collected live as described under [Discovery and throttling](configuration.md#discovery-and-throttling). Interactive docs
are at http://127.0.0.1:8000/docs.

## Database and migrations

The schema is managed with Alembic (`src/netpqc/db/migrations`). The API applies
pending migrations at startup, so a new SQLite file is created automatically.
The CLI uses the same `NETPQC_DATABASE_URL`:

```
alembic upgrade head
alembic revision --autogenerate -m "describe change"   # after changing db/models.py
alembic check                                          # fails if models and migrations differ
```

If you ran an early version that created `netpqc.db` without migrations, the
API refuses to start with a `LegacyDatabaseError`. Delete the old file
(`rm netpqc.db`) and restart; there is no upgrade path for it.
