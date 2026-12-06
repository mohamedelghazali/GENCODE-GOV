# Security Policy — GENCODE-GOV

GENCODE-GOV is a governance control plane and must never become an unmonitored attack surface. Please report security vulnerabilities **privately** rather than opening public GitHub issues.

> **Verification & Operational Bounds:**
> - **Repository-verified metadata:** [.well-known/security.txt](.well-known/security.txt) lists `mailto:m.elghazalisediki@gmail.com`, and GitHub Private Vulnerability Reporting is enabled in repository settings.
> - **Unverifiable from repository files:** Account-level notification delivery, mailbox monitoring cadence for `m.elghazalisediki@gmail.com`, and maintainer availability cannot be independently verified from repository files.
> - **Non-binding targets:** All response and remediation timelines in this policy are **non-binding best-effort targets**, not operational commitments, guarantees, or contractual commercial SLAs.

---

## Supported Versions

Only the latest `main` release line and active release tags receive security fixes.

| Version | Supported |
| :--- | :--- |
| `1.0.x` (`main`) | Yes |
| `< 1.0.0` | No |

---

## Private Disclosure Channels

1. **GitHub Private Vulnerability Reporting (Preferred):** Submit a private report via the repository **Security** tab (`Advisories` -> `Report a vulnerability`, enabled in repository settings).
2. **Direct Security Contact (Fallback):** Email **`mailto:m.elghazalisediki@gmail.com`** (matching [.well-known/security.txt](.well-known/security.txt)).

---

## Best-Effort Target Response Windows

*Note: These timelines are strictly non-binding best-effort targets and depend on maintainer availability.*

| Severity | Examples | Target Acknowledgment | Target Remediation |
| --- | --- | --- | --- |
| **Critical** | RCE in CLI/engine on an untrusted target repo, `SandboxExecutor` escape, workspace path traversal, tampering with hash-based evidence or commit-bound human-review attestations, or compromise of cryptographic release-signing keys | **2 business days** | **7–14 calendar days** |
| **High** | Fail-open gate bypass converting `FAIL`/`BLOCKED` to `PASS`, `O_NOFOLLOW`/`dir_fd` race, unauthorized rule/schema weakening, or supply-chain/lockfile verification bypass | **3 business days** | **14–30 calendar days** |
| **Medium** | Local CLI parser DoS or non-critical validation bypass | **5 business days** | **30–60 calendar days** |
| **Low / Hardening** | Defense-in-depth improvements or low-impact hardening | **10 business days** | **Next scheduled minor release (<= 90 days)** |

For the full 10-section operational runbook, see [docs/VULNERABILITY_RESPONSE.md](docs/VULNERABILITY_RESPONSE.md).

---

## Scope

Covers GENCODE-GOV itself — the repository, CLI, engine, schemas, workflows, and distribution artifacts. Security issues in projects governed by GENCODE-GOV are their maintainers' responsibility unless caused by a GENCODE-GOV rule or tool.

---

## Out of Scope

- Vulnerabilities in third-party dependencies should also be reported upstream; GENCODE-GOV may coordinate where its use is affected.
- Vulnerabilities requiring physical access without a relevant software attack path.
- Vulnerabilities in AI model providers or third-party services outside GENCODE-GOV's control.

---

## Coordinated Disclosure

GENCODE-GOV aims to follow a **90-calendar-day** coordinated disclosure window (extendable by **+30 calendar days** by mutual agreement) and credits reporters in release notes and published advisories unless anonymity is requested.

---

## Security Metadata

See [.well-known/security.txt](.well-known/security.txt) for machine-readable disclosure metadata.
