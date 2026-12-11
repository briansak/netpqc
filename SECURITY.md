# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue. Use
[GitHub's private vulnerability reporting](https://github.com/briansak/netpqc/security/advisories/new)
on this repository. Include the version (`netpqc --version`), what you
did, and what you expected. Do not include real credentials or customer data.

This is a spare-time project, so there is no response-time guarantee. Reports are read, and a
fix or a note on the limitation will follow.

## What counts

netpqc contacts devices, parses replies from them, and handles device credentials, so these
are in scope:

- A way to make netpqc send a command that is not on the allowlist (`core/allowlist.py`).
- A credential, key or token that is logged, stored, returned by the API or shown in a report.
- A malicious device reply (XML, TLS, SSH, IKE, Redfish) that crashes, hangs or compromises
  the scanner.
- Bypassing the API key, or reaching the dashboard from a non-loopback address when it should
  refuse.
- Anything that makes a scan contact addresses the user did not give it.

Out of scope: findings that need the API key to be disabled on purpose (`--no-auth`), and
ratings you disagree with (open an ordinary issue for those).

## Using netpqc safely

Scan only equipment you own or have written permission to assess. See
[docs/security.md](docs/security.md) and [docs/field-testing.md](docs/field-testing.md).
