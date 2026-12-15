# Web dashboard and HTML report

Run `netpqc serve`: it opens the dashboard signed in. Otherwise open
http://127.0.0.1:8000/ while the API runs (the page asks for the API key and says
where it comes from), or http://127.0.0.1:8000/scans/42
to open scan 42 directly (`/scans/42#host=10.0.0.7` also opens that host). The
NetPQC dashboard is server-rendered (Jinja2)
HTML with plain CSS and JavaScript, served by the API itself; it has no Node.js
or npm build and loads nothing from other origins. It uses a dark slate theme,
with a monospace face for IPs, algorithms, curves and key sizes.

`/scans/{id}` is both the dashboard page and the JSON API route. A client whose
`Accept` header ranks `text/html` above JSON (browser navigation) gets the page;
`*/*`, `application/json` and everything else get the authenticated JSON
response as before. Both carry `Vary: Accept`. The page shows the same shell
for any id, so it reveals nothing about which scans exist.

- **Navigation bar.** Scan selector (updates the URL; environments are listed first, see
  [Environments](#environments)), a live status indicator, and the core actions as buttons:
  **Environments**, **New Scan** and **Export** (CBOM JSON, CSV, standalone HTML, JSON).
  The **Settings** menu holds the rest: **Connect IPAM** (it shows the connected IPAM, e.g.
  "IPAM: NetBox"), **Updates** (see [Updates](#updates)) and **API key**. Settings shows an
  amber dot when an update is available or a restart is needed.
- **New Scan.** Targets (IPs, CIDRs, DNS names, one per line) with an optional
  environment (see [Environments](#environments)) and discovery
  methods `tls_probe`, `ssh_probe`, `ikev2`, `redfish`, `model_driven` (NETCONF
  plus RESTCONF) and `lldp_crawl`, plus `ssh`, `snmp` and `ct_logs` under "More
  methods"; evaluation standard, LLDP depth and crawl allowlist. With an IPAM
  connected, **Pull hosts from IPAM** adds matching devices to the Targets.
- **Connect IPAM.** NetBox or Nautobot type, address and a read-only API token;
  the connection is tested when you connect (see [IPAM targets](discovery.md#ipam-targets-netbox-nautobot)). Once connected,
  New Scan can pull hosts from it by site, device role, tag, tenant or platform
  (values are slugs or names, typed in; netpqc does not list them from the
  IPAM).
- **Authorized use.** The New Scan dialog shows the authorized-use warning and
  requires ticking the authorized-use statement before launching.
- **Live progress.** Hosts reached, the current crawl wave (seeds are wave 0),
  the phase (`queued`, `collecting`, `evaluating`, then the final status), the
  discovery methods and hosts in flight, and each host's CNSA tier as it is
  stored, streamed from `GET /scans/{id}/events`.
- **Folded hosts.** The report counts the hosts that returned data as the identified
  hosts. The posture gauge, the headline counts, the risk vector tiles, the cipher support
  gauge and the readiness donuts are taken of those, not of every address in the subnet.
- **Headline.** One sentence, such as "12 of 40 hosts offer algorithms outside
  CNSA 2.0" (rated hosts that are not compliant), followed by the classical-only
  and approved-only counts per protocol, the isolation candidates and the identified
  hosts that could not be rated. Hosts that returned no data are reported separately.
- **KPI cards.** Fleet CNSA 2.0 posture gauge (% of identified hosts compliant /
  transition / exposed), a fleet cipher support gauge (identified hosts whose ciphers are
  enforced, supported but not enforced, or not supported; the centre figure is
  the share that accept a compliant cipher at all), the HNDL risk vector (hosts
  with classical-only TLS, SSH or IKE key exchange), the TNFL risk vector
  (classical certificates and host keys), both counted against the identified
  hosts (those that returned data) rather than every address scanned, and
  the immediate isolation candidates (NSA CSA Action 6).
- **Post-quantum readiness per protocol.** For SSH, HTTPS and (when any host
  was probed) IPsec / IKE, a donut of hosts offering an NIST ML-KEM key
  exchange (pure or hybrid), only a pre-standard one (sntrup761, Kyber drafts),
  only classical ones, or not checked, plus the share offering post-quantum key
  exchange, of which ML-KEM, with no key exchange the standard approves, and
  with only approved ones. The counts are of the identified hosts.
- **Pillar posture rails.** One row per host, worst first (CNSA
  approval tier, then hosts needing isolation, then address). Hosts that
  returned no data (no SSH, TLS or other answer, or only refused connections)
  are folded into one line after the others ("246 hosts returned no data"),
  which expands to list them; a search that matches one opens the line, and
  hosts that answered but failed on a login stay in the main list. Each row: address,
  hostname and platform / role badges, then the host's rail: a CNSA verdict
  pill, three key-exchange nodes (SSH, HTTPS, IPsec / IKE; "harvest now,
  decrypt later") and two key-strength nodes (host key, certificate key; "trust
  now, forge later"), joined by a line. Each node is colored by tier and carries
  a symbol (✕ not approved, ▽ CNSA 1.0
  only, ◐ transition, ✓ compliant, ? unknown, – N/A, · not evaluated, explained
  in the legend), so it reads without color, with its tier and the algorithm
  that set it underneath; the tooltip lists every rated algorithm. Selecting a node opens the
  host at that protocol's card. Search matches IPs, hostnames, vendors,
  algorithms and host key fingerprints; the **All / Compliant / Transition /
  Exposed / Isolation Needed** pills filter by the pillar chosen next to them
  (CNSA approval by default; "Exposed" includes legacy). Columns sort.
- **Host view.** Each row expands to the host: address, DNS name, platform,
  ports seen, evaluation time, HNDL / TNFL exposure and, in the dashboard,
  **Re-scan this host** (same methods minus `lldp_crawl`, same standard, after
  confirming the authorized-use statement). Protocol cards ("SSH · tcp/22",
  "TLS · tcp/443", "IKE · udp/500") show the banner or server name, a one-line
  key exchange verdict, host keys with their SHA-256 fingerprints, and every
  algorithm the probe saw, grouped (key exchange, host key algorithms, ciphers,
  MACs; versions, groups, cipher; IKE groups, RFC 9370 additional key
  exchanges, encryption, PRF, integrity) and graded on its own against the
  scan's standard (CNSA 2.0, CNSA 1.0, PQ transition, not approved, unrated).
  Cards sit side by side on wide screens. A "Support and remediation" panel above
  them lists each choice that is not enforced, with the compliant and non-compliant
  options accepted and the fix (configuration, or upgrade or replace); each card
  repeats those chips for its endpoint, and TLS cards list every accepted cipher suite
  per version and grade each certificate of the chain the server sent. Below the cards, **Show evidence
  transcript** (collapsed, and a plain HTML disclosure that works offline)
  expands each exchange the probe made, with its time to the millisecond, what
  was sent, what came back and whether the offer was accepted or refused, with
  **Copy transcript** for tickets; printing opens it. Also below:
  certificates (expiry, SANs, key, signature), the remediation plan (isolation
  first, then the worst pillars, then findings), how each pillar was rated
  (tier, rated algorithms, source) and every finding with its raw evidence.

`GET /scans/{id}/report?format=html` and `netpqc report <id> --format html`
produce the same report as one self-contained file (`netpqc-scan-{id}.html`):
styles, script and SVG icons are inline, so it opens offline from disk or an
email attachment, and search, filters, sorting and row expansion work there
too. Without JavaScript (some mail previewers) it still shows everything, with
every host's details expanded. **Print / PDF** (or the browser's print) uses a
print stylesheet: white background, landscape, no controls, every row expanded,
for PDF export and executive briefings.

Security:

- The page at `/` (and `/scans/{id}` for browsers) and its static files hold
  no scan data and need no key. All
  data is fetched with the `X-API-Key` header. The dashboard asks for the key
  on the first `401` and keeps it in the tab's `sessionStorage` (gone when the
  tab closes). Serve it over HTTPS or on localhost only, as with the API.
- The progress stream and the report panel (`GET /ui/scans/{id}/panel`)
  require the key like every API route. The stream is read with `fetch()` so
  the key travels in a header, never in a URL.
- The dashboard is served with `Content-Security-Policy: default-src 'self';
  script-src 'self'; style-src 'self'; ... frame-ancestors 'none'`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `nosniff`. It
  uses no inline scripts, styles or event handlers.
- The HTML report carries `default-src 'none'` and allows only its own inline
  style and script by SHA-256 hash (as a `<meta>` tag in the file, and as a
  response header from the API). It loads nothing and submits nothing, so a
  hostile string in the scan data can neither run script nor send data out.
- Hostnames, banners, transcripts, evidence and errors come from the devices and
  are HTML-escaped on the server; the dashboard inserts other data with
  `textContent` only.
- Transcripts are summaries the probes write as they go (algorithm names, key
  types and sizes, fingerprints, alerts), not packet captures: they hold no
  raw key material, are capped at 96 steps per probe and 4,000 characters per
  message, and non-printable bytes are replaced. The SSH probe disconnects
  before NEWKEYS and never authenticates; the transcript says so.

Events on `GET /scans/{id}/events` (`text/event-stream`; `data` is one line of
JSON): `progress` (status, host counters, `hosts_reached`, `wave`, `phase`,
`in_flight` (at most 16 addresses), `in_flight_count`, `methods_in_flight`, and
the live steps: `activity` (host, service, port and start time of each probe
running now, at most 24, with `activity_count`) and `recent` (the last 12 steps
with duration and `done` / `failed`), when any of them changes), `host` (one
per newly evaluated host: address, hostname, `cnsa_status`, HNDL / TNFL
exposure, `requires_isolation`, error), then `done` with the final status. The
dashboard's **Live scan** card shows these as "Working on" (with a running
timer per step) and "Just finished". Steps are tracked in memory by the process
that runs the scan, hold only addresses and fixed service names, and are empty
once the scan ends. The
stream polls the database once a second, sends a `: keep-alive` comment every
15 s, and ends with `timeout` after an hour (reconnect to continue).

```
curl -N -H "X-API-Key: $NETPQC_API_KEY" http://127.0.0.1:8000/scans/1/events
curl -H "X-API-Key: $NETPQC_API_KEY" -OJ "http://127.0.0.1:8000/scans/1/report?format=html"
```

## Environments

One scan shows what was seen on one run. An **environment** groups the scans of one network,
and its report combines them. Use it when a network is scanned in parts (by site, by
discovery method, or again later) and you want one picture of the whole.

- **Creating.** **Environments** lists them and creates one (a name, optionally a
  description). Each has **Open** (the combined report) and **Manage**. Pick an environment in
  **New Scan** to put the new scan in it from the start.
- **Managing.** **Manage environment** (in the report's header, or **Manage** in the list) opens
  a screen of its own, so a long list of scans never pushes the report down. It has the
  environment's name and description, the scans in it (**Remove** takes one out and keeps it),
  and the newest 200 scans that are not in it (**Add**; a scan that is in another environment
  moves, and a scan is in at most one environment). Both lists have a filter box that matches
  the scan number, description, targets and, for the second list, the environment it is in now.
  **Delete environment** keeps its scans.
- **Scan descriptions.** New Scan has an optional **Description**, a note such as "Building 2
  closets, after the firmware upgrade". It shows in the scan picker and at the head of the scan's
  report. A scan does not have to be in an environment when it is made: describe it, and add it
  to an environment later from the management screen, where every row's description can be
  edited and saved (Enter or **Save**).
- **The combined report.** Each host is listed once, with the newest data for each part (see
  below), and every host is rated again with the current rules, so the verdicts match a single
  scan's. The posture cards, the matrix and the host views work as for a scan.
- **Where each part came from.** A host's drill-down has a table of every part: the scan it came
  from, when it was observed and its age. Parts are never dropped for being old; the age is
  shown so you can judge it. If the newest scan of a host failed, its error is shown and the
  data comes from the earlier scans that reached it.
- **Read-only.** An environment has no single scan to re-scan from, so the hosts of an
  environment offer no **Re-scan this host**; re-scan from the scan that holds the host.
  **Export** works here too: CBOM JSON, CSV, standalone HTML and JSON, each covering the whole
  environment. The CSV's first column is `environment_id`, and the CBOM names the environment.
- **Shape of the picture.** For a single-valued part (the platform, the cipher configuration,
  boot state, one probe), the newest scan that has it is used whole, so its fields agree with
  each other. For lists (TLS endpoints, certificates, neighbors, protocol configuration), the
  union is kept, with the newest entry for each key. The platform prefers the scan that
  identified the vendor.

Nothing is stored for an environment: its report is computed from its scans each time it is
opened, so adding or removing a scan changes it at once. The URL stays on the dashboard
(`/`) for an environment; reopen it from **Environments**.

## Updates

**Settings > Updates** shows the running version and the newest release. It turns amber
("Update available") when the last check found a newer one.

- **Check for updates** lists the project's release tags on GitHub: one request, with
  `git ls-remote` when git is installed (the same route an update uses), else the GitHub API.
  It sends no host names, scan data or settings, only your address to GitHub. Nothing else in
  netpqc contacts GitHub after the first install, so the check happens only when you click it.
  Set `NETPQC_UPDATE_CHECK=auto` to also check when the dashboard opens, at most once a day.
  `NETPQC_UPDATE_CHECK=off` removes the check and the update (see
  [Update checks](configuration.md#update-checks)).
- **Update to X** appears when the copy is a git checkout and can be moved to the release
  safely. It asks for a second click, then fast-forwards the checkout to the release's tag.
  It never merges: local commits or edits to tracked files stop it, and the dialog says why.
  A scan in progress also stops it. It needs an API key, or `netpqc serve --no-auth`.
- **Restart afterwards.** The server keeps running the old code until you stop it
  (Ctrl+C) and run `./netpqc` again, which reinstalls changed dependencies and migrates the
  database. A restart ends a running scan.
- **Zip or package installs** are shown the release notes and a download link instead of an
  update button.

A release tag is not signed, so an update trusts the GitHub repository exactly as `git pull`
does. The release's `pyproject.toml` must name the tag's version, or the update is refused.
