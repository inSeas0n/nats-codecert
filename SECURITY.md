# Security Policy & Defensive Disclosure Protocol

## Scope & Upstream Posture

`NatsCodeCert` is a defensive-only formal verification repository targeting `nats-io/nats-server` tag `v2.15.4` (commit `0045630c9d65e23d6173642b071d4c5d78d0de87`, Apache-2.0). All `12` advisories formalized in this campaign (`N01–N12`) are **already patched upstream** in `v2.15.4`:

- **Offline Audit Status:** `CLEAR_PUBLIC_PATCHED_UPSTREAM` (`auto_embargo_latched: false`, `0` unpatched defects identified across all 12 audited surfaces in `artifacts/live_audit_report.json`).
- **Zero Live Probing:** Every parity test and historical reverse-patch witness runs exclusively offline against local loopback (`127.0.0.1`) ephemeral listeners inside disposable temporary directories (`CGO_ENABLED=0`, `GOPROXY=off`).

## Reporting Vulnerabilities in Upstream `nats-server`

If an unpatched security vulnerability is ever discovered in `nats-io/nats-server`:

1. **Do not** open a public GitHub issue, public PR, or public dataset export.
2. Latch `auto_embargo_latched = true` in `artifacts/live_audit_report.json` (which automatically suppresses public HF export rows to `0`).
3. Follow the official NATS Security Policy at <https://github.com/nats-io/nats-general/blob/main/SECURITY.md> and submit a private report directly through the official `nats-server` GitHub Security Advisory portal:
   - **Private Reporting Portal:** <https://github.com/nats-io/nats-server/security/advisories/new>
   - **Advisory Archive:** <https://advisories.nats.io/>
   - **Advisory Policy:** <https://advisories.nats.io/advisory-policy>

## Reporting Issues in `NatsCodeCert`

To report a soundness issue, harness bug, or trust-boundary regression in `NatsCodeCert` itself, contact Jordan D. Endres at `jdendres93@gmail.com` (`@inSeas0n`, ORCID `0009-0007-1081-324X`).
