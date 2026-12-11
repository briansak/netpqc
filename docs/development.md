# Development

## Tests and checks

Install the tools with `./netpqc setup --extras dev` and activate `.venv`, then:

```
pytest
ruff check .
ruff format --check .
mypy --strict src
```

`mypy --strict` is clean on `src`. The test modules are not yet annotated to the same
standard, so they are not part of the check.

## Project layout

```
netpqc, netpqc.cmd  Launchers (macOS/Linux, Windows): set up .venv on first run, then start netpqc
bootstrap.py        What the launchers run: finds Python, installs, reads .env (standard library only)
docs/               Documentation (the README links to it)
src/netpqc/
  __main__.py      python -m netpqc
  collectors/
    base.py        Abstract BaseCollector, normalized data models, vendor registry
    cisco.py       Cisco IOS / IOS-XE collector (Netmiko)
    linux.py       Linux collector (paramiko): read-only, non-root facts and package versions
    cisco_protocols.py  Parsers for SNMP, BGP, MACsec, RADIUS/TACACS+ configuration
    sshkeys.py     Loads an SSH private key and optional user certificate from credential text
  db/
    models.py      Host, Scan, ScanHost, Finding
    session.py     Engine, sessions, and migrations at startup
    migrations/    Alembic environment and revisions
  api/
    main.py        FastAPI app (/health, /scan, /scans, /scans/{id}/report, dashboard)
    auth.py        X-API-Key authentication (NETPQC_API_KEYS)
    local_only.py  Loopback Host / same-origin guard (NETPQC_LOCAL_ONLY, serve --no-auth)
    ipam_connections.py  Dashboard IPAM connections (memory only) over the environment's
    report.py      Fleet summary, risk matrix summary, JSON/CSV report export
    schemas.py     Request and response models
    service.py     Scan records shared by the API and the CLI
  cli.py           `netpqc scan`, `netpqc report`, `netpqc serve`
  launcher.py      `netpqc serve`: ephemeral API key, sign-in link, uvicorn
  reports/
    cbom.py        CycloneDX 1.6 CBOM export
    html.py        Report view model (KPI cards, heatmap matrix, host view)
    insights.py    Headline, protocol readiness, graded algorithms, transcript views
  ui/
    routes.py      Dashboard pages (/ and /scans/{id} by Accept), static files, panel, SSE
    pages.py       Dashboard page shell, New Scan and Connect IPAM options
    events.py      Scan progress (wave, phase, in flight) as Server-Sent Events
    templating.py  Jinja2 environment (autoescaped) and packaged static assets
    icons.py       Inline SVG icon sprite
    templates/     dashboard.html, report.html, report_body.html, _drilldown.html
    static/        netpqc.css (incl. print), report.js (filter/sort/expand/copy), dashboard.js
  core/
    vault.py       Credential providers (env, keyring, per-host logins), redaction
    loginguard.py  Login limits: one attempt, no retry of a refusal, circuit breaker, cap
    allowlist.py   Read-only CLI commands, NETCONF operations, RESTCONF paths
    observations.py  Probe / certificate / CT data models and source tags
    activity.py    Live host / service steps shown on the dashboard's progress card
  standards/
    catalog.yaml   CNSA 2.0 and NIST PQC algorithm tiers, TLS codepoints, remediation,
                   CSA PP-26-4956 actions and threat vectors, CBOM algorithm data
    catalog.py     Catalog schema and lookups
  runner.py        Background scan: pick source, collect (crawl waves), evaluate, store
  rules/
    cisco.yaml     What counts as PQC-ready for Cisco platforms (and juniper, arista,
                   paloalto, fortinet, linux: wire-graded vendors)
    loader.py      RulesLoader: validates and loads rules files
    models.py      Rules schema and platform matching
  discovery/
    orchestrator.py  Per-host discovery plans, merging, concurrency and timeouts
    methods.py       Discovery method names and HostTarget
    fingerprint.py   Vendor detection (SNMP sysObjectID / sysDescr, SSH banner, TLS certificate)
    neighbors.py     CDP neighbor records (SNMP cdpCacheTable)
    lldp.py          LLDP-MIB and CLI neighbors, crawl policy
    ssh_prober.py    Credential-less SSH algorithms and host keys
    tls_prober.py    ClientHello group probing, cipher suite enumeration, certificate fetch
    capture.py       Records probe traffic from a lab host and replays it in tests
    identity.py      Device identity from SNMP, SSH banners and certificates
    transcript.py    Bounded, sanitized evidence transcripts of probe exchanges
    certs.py         X.509 parsing (key, curve, signature hash, SAN, SCTs)
    model_driven.py  NETCONF / RESTCONF clients and YANG extraction
    cert_transparency.py  crt.sh client (opt-in)
    ikev2.py         Credential-less IKE_SA_INIT probing (UDP 500 / 4500)
    redfish.py       Redfish BMC certificates, protocols and security policy
    ipam.py          NetBox / Nautobot device ingestion
    snmp.py          Optional pysnmp client (netpqc[snmp])
  evaluators/
    findings.py    FindingDraft and the status-to-severity mapping
    gates.py       No-match, hardware refresh, and PQC version gates
    ssh.py         SSH KEX and host key evaluation
    tls.py         TLS version, cipher and certificate evaluation
    ipsec.py       IKE version and key exchange group evaluation
    platform.py    Secure Boot, trust anchor and image signature checks
    host.py        HostSnapshot and evaluate_host (runs gates, then evaluators)
    cnsa2.py       Five-pillar CNSA 2.0 / NIST PQC risk matrix, deprecations, threat vectors
    support.py     Enforced / supported-not-enforced / not-supported classification and fix text
    vendor_path.py Vendor documentation notes for pillars that are still classical
    coverage.py    Per-host coverage level (wire, rules, config) and its gaps
    advisory.py    Containment candidates (requires_isolation, CSA Action 6)
    collector_adapter.py  Builds HostSnapshot from collector output
tests/
  lab/             Captures of real SSH and TLS servers and containers.sh, which recreates them
```
