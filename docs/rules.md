# Rules and severity

## Rules and severity

Rules live in `src/netpqc/rules/<vendor>.yaml`. All files are loaded and validated
when the API starts, and an invalid file stops startup. `os_family` must be unique
across files, and the file name must match the vendor key reported by the collector.

Evaluators follow these policies:

- No platform entry matches a device: both pillars are `unknown`, with a finding
  saying no rules matched.
- `min_version_for_pqc: null` means no PQC path exists. The result is `unknown`
  (never `ready`). For containment it also means "no release has PQC" and flags the host
  for isolation, except where the platform section sets `not_assessed: true` (the rules
  do not assess that part of the host, as for Linux). To be stricter, set `NO_PQC_PATH_STATUS` in
  `evaluators/gates.py` to `vulnerable`.
- A model in `hardware_refresh_models` is `vulnerable`, severity `high`, with the
  recommendation "hardware refresh required".

SSH is classified from the key exchange algorithms the server offers: all ready is
`ready`, ready plus classical is `hybrid`, no ready but some upgradable is
`upgradable`, otherwise `vulnerable`. Each vulnerable algorithm also gets its own
finding. Missing data (SSH not collected, no KEX list) is `unknown`.

TLS gives one finding per endpoint. The lowest offered version counts: TLS 1.2
when the rules require 1.3 is `upgradable`, anything else below the minimum is
`vulnerable`. IPsec gives one finding per policy: IKE below `ike_version_min` is
`vulnerable`, and key exchange groups are classified like SSH (ready, hybrid,
upgradable, vulnerable). Platform gives one finding per required check (Secure
Boot, trust anchor, image signature); a fact the collector could not determine
is `unknown`. When several checks combine, the worst wins, and `unknown` ranks
above `upgradable`.

`evaluate_host(HostSnapshot)` runs the gates first, then each evaluator whose
scope the gates did not decide. Build snapshots with
`evaluators/collector_adapter.py`; its `tls_collected` / `ipsec_collected` flags
separate "collected, none configured" (`ready`, nothing to attack) from "not
collected" (`unknown`).

Severity is derived from status in one place (`evaluators/findings.py`):

| pqc_status | severity |
| --- | --- |
| ready | info |
| hybrid | low |
| upgradable | medium |
| vulnerable | high |
| unknown | medium |

## Adding a vendor

1. Create `src/netpqc/collectors/<vendor>.py` with a subclass of `BaseCollector`.
2. Set the class attribute `vendor = "<vendor>"`. This registers it automatically.
3. Implement `connect`, `disconnect`, `get_platform_info`, `get_crypto_config`,
   and `get_boot_integrity`. Implement `abort` too (close the session without
   blocking) so a host timeout can stop the worker thread.
4. Import the module in `collectors/__init__.py`.

Return `None` for any fact you cannot determine. Unknown is not the same as
"not enabled", and evaluators rely on that difference.
