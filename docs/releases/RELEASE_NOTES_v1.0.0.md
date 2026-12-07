# GENCODE-GOV v1.0.0 Release Notes

**Release Version:** `1.0.0` (`Development Status :: 5 - Production/Stable`)  
**Python Support:** `3.11`, `3.12`, `3.13` (`Linux`, `macOS`, `Windows`)  
**License:** MIT

## 1. Overview

**GENCODE-GOV v1.0.0** is the first stable production release of the deterministic engineering governance and verification framework for AI-agent-generated software. AI coding agents author and remediate code through portable `SKILL.md` workflows and [AGENTS.md](../../AGENTS.md), while the deterministic Python engine (`gencode-gov`) independently verifies evidence, withholds readiness (`BLOCKED`) whenever required verifiers or human attestations are absent, and binds SHA-256 tamper-evident evidence (`EVID-GENCODE-GOV-*`) to exact Git commits.

## 2. v1.0.0 Stability & Compatibility Guarantees

Starting with `1.0.0` ([VERSIONING.md](../VERSIONING.md)), GENCODE-GOV guarantees within the `1.x` major series:
- **CLI Contract:** Subcommands (`version`, `doctor`, `validate`, `project init`, `install`, `inspect`, `verify`, `assess`, `report`, `diff-check`, `attest`, `drift`, `status`, `audit`) and documented flags remain backward-compatible.
- **Normative Schemas & Rules:** All `15` Draft 2020-12 JSON Schemas (`$id` `1.0.0`) and `47` active `SE-*` rule IDs across `16` engineering domains are permanent; breaking schema changes require a new versioned `$id`.
- **Standalone Distribution:** Both wheel (`gencode_gov-1.0.0-py3-none-any.whl`) and sdist (`gencode_gov-1.0.0.tar.gz`) bundle the complete normative catalog (`manifest/`, `rules/`, `schemas/`, `system/`, `languages/`, `projects/`) and execute outside a source checkout without requiring `GENCODE_GOV_ROOT`.

## 3. Installation Instructions

### Option A — Standalone Wheel Installation (Recommended)
```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1

python -m pip install --require-hashes --no-deps -r requirements.lock
python -m pip install --no-deps gencode_gov-1.0.0-py3-none-any.whl
gencode-gov version
gencode-gov doctor
gencode-gov validate --json
```

### Option B — Reproducible Build from Source Checkout or Sdist
```bash
python -m pip install --require-hashes --no-deps -r requirements-dev.lock
SOURCE_DATE_EPOCH=1764979200 python -m build --no-isolation
sha256sum dist/gencode_gov-1.0.0-py3-none-any.whl dist/gencode_gov-1.0.0.tar.gz
```

## 4. Artifact Integrity, SBOM & Supply-Chain Verification

Once the `v1.0.0` release tag is authorized and published via `.github/workflows/slsa-release.yml`, verify downloaded release assets before installation:

1. **SHA-256 Checksums:**
   ```bash
   sha256sum -c SHA256SUMS
   ```
2. **Keyless GitHub OIDC Sigstore Bundles (`cosign >= 3.1.4`):**
   ```bash
   cosign verify-blob \
     --bundle gencode_gov-1.0.0-py3-none-any.whl.sigstore.json \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     --certificate-identity-regexp '^https://github[.]com/mohamedelghazali/GENCODE-GOV/[.]github/workflows/slsa-release[.]yml@refs/tags/v1[.]0[.]0$' \
     gencode_gov-1.0.0-py3-none-any.whl
   ```
3. **SLSA Provenance (`slsa-verifier >= 2.7.1`):**
   ```bash
   slsa-verifier verify-artifact gencode_gov-1.0.0-py3-none-any.whl \
     --provenance-path multiple.intoto.jsonl \
     --source-uri github.com/mohamedelghazali/GENCODE-GOV \
     --source-tag v1.0.0
   ```

> **Pre-Publication Note:** Prior to maintainer authorization and publication of the `v1.0.0` GitHub Release tag, legacy published GitHub Release assets remain at `SLSA Build L0` ([COMPATIBILITY.md](../../COMPATIBILITY.md)). Do not treat workflow presence alone as published provenance until `multiple.intoto.jsonl` and `*.sigstore.json` are attached to the published `v1.0.0` release.

## 5. Known Operational & Platform Boundaries

- **OS Process Isolation:** All core CLI commands and deterministic `gencode-gov audit` subcommands run natively on Linux, macOS, and Windows (`Python 3.11`–`3.13`). Kernel network-namespace isolation (`bwrap --unshare-net` / `unshare -r --net`) is Linux-only; macOS (`rlimit-only`) and Windows (no POSIX `rlimits`) fail unsupported `SandboxExecutor` checks closed to `BLOCKED`.
- **Delegated `TSAR` SAST Authority:** `TSAR >= 1.1.0` is an external security scanner (`tsar-e2e.yml` verifies real integration in CI). In environments where `TSAR` is not installed, `software-security` verification resolves fail-closed to `BLOCKED`.
