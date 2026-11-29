# Changelog

All notable changes to **GENCODE-GOV** are documented in this file.

The format follows Keep a Changelog and adheres to Semantic Versioning (`0.x` pre-1.0 policy in `docs/VERSIONING.md`).

## [Unreleased]

### Added
- Cryptographic SHA-256 hash-pinned runtime (`requirements.lock`) and development (`requirements-dev.lock`) lockfiles managed via `scripts/dependencies/lock_dependencies.py`.
- Human review attestation CLI (`gencode-gov attest`), scoped diff checking (`gencode-gov diff-check`), longitudinal governance drift tracking (`gencode-gov drift`), and SARIF 2.1.0 (`--sarif`) / standalone HTML (`--html`) assessment exports.
- Enterprise adoption guide (`ONBOARDING.md`), six-tier agent and runtime compatibility matrix (`COMPATIBILITY.md`), operational vulnerability response runbook (`docs/VULNERABILITY_RESPONSE.md`), and standards-mapped world-class readiness assessment (`docs/governance/WORLD_CLASS_READINESS_ASSESSMENT.md`).
- PEP 621 operating system (`Linux`, `MacOS`, `Windows`) and PEP 561 `Typing :: Typed` package classifiers in `pyproject.toml`.

### Changed
- Completed full repository-wide `GENCODE-GOV` identity consolidation (`src/gencode_gov/`, `.gencode-gov/`, `GencodeGovError`, `EVID-GENCODE-GOV-*`, `gencode-gov:commit-sha`, and `skills/gencode-gov/`).
- Packaged `skills/gencode-gov/` with self-contained `references/` (`OPERATIONAL_CONTRACT.md`, `SECURITY_POSTURE.md`, `ENGINEERING_CHARTER_AND_DOMAINS.md`, and `VERIFICATION_AND_ADOPTION.md`) for persistent and project-scoped installation via `npx skills add`.
- Added the `Adopting GENCODE-GOV in AI Agent Workflows` guide in `README.md` covering persistent global/project Agent Skills installation and conversation-only adoption.
- Eliminated internal Python module import cycles (`SE-ARC-002` `0` cycles) across `src/gencode_gov/`.

### Fixed
- Made `src/gencode_gov/security_audit/sandbox.py` import-safe on Windows where Python's POSIX `resource` module is absent, enabling `gencode-gov audit runtimes` and deterministic single-process security audit commands across Linux, macOS, and Windows while failing `SandboxExecutor` closed (`BLOCKED`) when POSIX `rlimits` are unavailable.
- Enforced fail-closed exit codes for `gencode-gov doctor` and `gencode-gov verify . --domain testing` in `.github/workflows/self-test.yml` and `.github/workflows/installation-test.yml`, and added 3-OS `gencode-gov audit runtimes --json` CI verification.

### Security
- Added mandatory IETF RFC 9116 `Expires` field to `.well-known/security.txt` and reconciled operational disclosure SLAs across `SECURITY.md` and `docs/VULNERABILITY_RESPONSE.md`.
- Removed stale write-permitted `.github/workflows/ruff-autofix-once.yml` workflow and pinned `pip-licenses==5.5.5` and `zizmor==1.33.1` in `.github/workflows/security.yml`.

## [0.1.0] - 2026-11-26

### Added
- Normative `SE-*` YAML governance rule catalog across 16 software engineering domains, 9 language profiles, and 8 project governance profiles validated by Draft 2020-12 JSON Schemas.
- Deterministic Python verification, tamper-evident SHA-256 evidence store, CycloneDX SBOM and SLSA/Sigstore attestation verifiers, weighted gate scorer, and commit-bound Markdown/JSON reporting engine (`gencode-gov`).
- Six-phase coverage-led source security audit subsystem (`gencode_gov.security_audit`) across 19 attack classes with both deterministic single-process execution and OS-isolated multi-agent session orchestration (`gencode-gov audit`).
- Specialist agent role definitions (`agents/`), 10 portable `SKILL.md` packages (`skills/`), packaged model HTTP adapters, TSAR security-authority contract, and multi-platform CI workflows.
