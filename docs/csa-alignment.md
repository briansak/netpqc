# NSA CSA PP-26-4956 alignment

Findings, reports and the CBOM follow the NSA Cybersecurity Advisory
PP-26-4956 (December 2026). The mapping is data in the `advisory` section of
`catalog.yaml`.

**Threat vector and action.** Every finding has a `threat_vector` and a
`csa_action_reference` (for example `Action 2: Move TLS services to TLS 1.3
with approved crypto profiles`):

| Threat vector | Findings |
| --- | --- |
| `HNDL` (harvest now, decrypt later) | SSH, HTTPS and IKE key exchange (`ssh_kex`, `https_kex`, `ike_kex`), rules-based `ssh` / `tls` / `ipsec` findings, deprecated protocol versions |
| `TNFL` (trust now, forge later) | Host keys and certificates (`host_key`, `cert_key`, including the BMC HTTPS certificate from Redfish), SSH host key findings, Secure Boot, trust anchor and image signing |
| `N/A` | The overall `cnsa_approval` rating, "no rules matched", scan errors, isolation |

The hardware refresh gate is tagged by its category (transport HNDL, platform
TNFL) with Action 6. A hybrid finding keeps its pillar's vector (a hybrid key
exchange is still about HNDL); `HYBRID_TRANSITION` exists in the enum but is
not emitted.

**Deprecated protocol versions.** With `eval_standard` set, these become
findings with a `finding_code`. They lower the overall rating like weak
symmetric ciphers:

| `finding_code` | When | Tier |
| --- | --- | --- |
| `DEPRECATED_TLS_VERSION` | A listener accepts TLS below 1.3 | TLS 1.1 or older: exposed. TLS 1.2: legacy (exposed with non-CNSA groups or RSA-2048 key transport), transition when the listener also offers TLS 1.3 with a PQC group |
| `DEPRECATED_SSH_VERSION` | SSH banner or configuration 1.x / 1.99 | exposed |
| `DEPRECATED_IKE_VERSION` | IKEv1 answer or configured IKEv1 policy | exposed |

TLS 1.3 is required for `COMPLIANT_CNSA2`. The TLS remediation follows Action
2: move to TLS 1.3 with an approved profile and then disable older versions;
where 1.3 is not possible, allow only TLS 1.2 with CNSA 1.0 suites and record
the service in the Action 6 mitigation plan. The advisory allows TLS 1.2 as a
CNSA 1.0 fallback, so it is not rated exposed.

**Supported but not preferred.** A tier reflects what a host offers, so a
standard PQC or hybrid exchange next to a classical one still rates transition.
The matrix also records whether a modern client would actually get it
(`matrix.preferences`: `pqc_preferred`, `pqc_not_preferred` or
`prestandard_preferred`, with the exchange negotiated, the PQC options on
offer, and the basis). It adds a drill-down note on the pillar, a
`PQC_NOT_PREFERRED` finding (medium, or low when a pre-standard hybrid is
picked) for the `*_not_preferred` cases, a "PQ not preferred" chip on the
report row, and a `pqc_not_preferred` CBOM property. It does not change any
tier. Only standard exchanges (ML-KEM and its hybrids) count as the PQC option;
pre-standard ones (sntrup761, Kyber drafts) do not.

- **TLS** (`https_kex`): the first probe offers every group, post-quantum first,
  and records the server's pick (`preferred_group`). A classical pick means the
  server prefers it. Scans stored before this check have no pick and get no
  verdict.
- **SSH** (`ssh_kex`): the client's list decides the exchange (RFC 4253 section
  7.1), not the server's order, so the check applies the `KexAlgorithms` order
  of a current OpenSSH client to what the server advertises. A standard hybrid
  that current OpenSSH does not offer is reported as not preferred.
- **IKEv2** is not covered: the probe already records the selected group.

**Containment.** `requires_isolation` (with `isolation_reasons`) is set on a
scan host when the vendor rules say no software or configuration change can
give it PQC: the model is on `hardware_refresh_models`, or the rules have
`min_version_for_pqc: null` for the platform or SSH, unless the platform section sets
`not_assessed: true` (Linux), which means the rules do not assess the platform. Weak
algorithms seen on the wire do not set it, since configuration can usually fix them. A
host that needs an upgrade rather than isolation is shown as "Not supported" in the
support panel. With
`eval_standard` a `REQUIRES_ISOLATION` finding (Action 6) is added. Neither
changes the gated pillar statuses.

**Exposure.** `hndl_exposure` and `tnfl_exposure` per host are the worst tier
of that vector's pillars and deprecations: `none` (compliant), `low`
(transition), `legacy_cnsa1`, `high` (exposed), `unknown` or `not_applicable`.
The fleet summary counts `hndl_exposed_hosts_count` and
`tnfl_exposed_hosts_count` (hosts at `legacy_cnsa1` or `high`, meaning
classical-only cryptography for that vector) and
`containment_candidates_count`.

**CBOM.** `GET /scans/{id}/report?format=cbom` and `netpqc report <id> --format
cbom` export a CycloneDX 1.6 Cryptography Bill of Materials. It contains:

- one `device` component per host, with properties `cnsa_approval_status`,
  `hndl_exposure`, `tnfl_exposure`, `requires_isolation` and the pillar tiers;
- nested `cryptographic-asset` components for TLS (per listener and version),
  SSH and IKE (`ikev2TransformTypes`) protocols, certificates and public keys;
- shared algorithm components with primitive, parameter set, curve, classical
  and NIST quantum security levels, and the netpqc `tier`.

The metadata carries `csa_advisory_reference` and `evaluation_standard`. Tests
validate the output against the official CycloneDX 1.6 JSON schema.
