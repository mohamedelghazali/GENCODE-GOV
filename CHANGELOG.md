# Changelog

All notable changes to **GENCODE-GOV** are documented in this file.

The format follows Keep a Changelog and adheres to Semantic Versioning (`0.x` pre-1.0 policy in `docs/VERSIONING.md`).

## [Unreleased]

## [1.0.0] - 2026-12-06

First stable production release (`Development Status :: 5 - Production/Stable`), establishing SemVer 2.0.0 stability guarantees across the `gencode-gov` CLI, Python public API, Draft 2020-12 JSON Schemas (`$id` `1.0.0`), and permanent `SE-*` rule identifiers.

### Added
- Deterministic PEP 517 build backend (`_build_backend.py`) and `MANIFEST.in` bundling the complete normative catalog (`manifest/`, `rules/`, `schemas/`, `system/`, `languages/`, `projects/`, `VERSION`, `README.md`, `AGENTS.md`) under `gencode_gov/resources/catalog/` with bit-for-bit `SOURCE_DATE_EPOCH` SHA-256 reproducibility across wheel, sdist, and sdist-to-wheel rebuilds.
- Standalone non-editable wheel and sdist runtime catalog resolution across `config.py`, `cli.py`, `security_audit/validators.py`, and `polyglot_quality_runner.py` without requiring `GENCODE_GOV_ROOT`.
- Automated 11-gate artifact-level release qualification runner (`scripts/release/qualify_release.py`) generating JSON and Markdown qualification reports (`PASS` / `FAIL` / `BLOCKED`), `SHA256SUMS`, and CycloneDX SBOM verification.
- SHA-256 hash-pinned lockfiles (`requirements.lock`, `requirements-dev.lock`), human attestation CLI (`gencode-gov attest`), diff checking (`gencode-gov diff-check`), drift tracking (`gencode-gov drift`), and SARIF 2.1.0 / HTML assessment exports.
- Enterprise adoption guide (`ONBOARDING.md`), compatibility matrix (`COMPATIBILITY.md`), vulnerability runbook (`docs/VULNERABILITY_RESPONSE.md`), standards traceability matrices (`docs/governance/WORLD_CLASS_READINESS_ASSESSMENT.md`), and v1.0.0 release notes (`docs/releases/RELEASE_NOTES_v1.0.0.md`).

### Changed
- Promoted canonical system, package, and self-governance lifecycle metadata to `1.0.0` (`stable` / `production` across `VERSION`, `pyproject.toml`, `src/gencode_gov/__init__.py`, `manifest/system.yaml`, `.gencode-gov/config.yaml`, and `.gencode-gov/project.yaml`).
- Consolidated `GENCODE-GOV` repository identity, packaged `skills/gencode-gov/` with self-contained `references/`, and eliminated internal Python import cycles (`SE-ARC-002` `0` cycles).

### Fixed
- Made `src/gencode_gov/security_audit/sandbox.py` import-safe on Windows and normalized snapshot digest keys to POSIX paths, enabling all 11 `gencode-gov audit` subcommands across Linux, macOS, and Windows while failing unsupported `SandboxExecutor` isolation closed (`BLOCKED`).
- Enforced fail-closed exit codes for `gencode-gov doctor` and `gencode-gov verify . --domain testing` across `ci.yml`, `self-test.yml`, and `installation-test.yml`.

### Security
- Hardened `Protect main` Ruleset with conversation resolution and 12 required status checks across Linux, macOS, and Windows CI, security gates, Syft SBOM commit binding, and real TSAR E2E verification.
- Extended `slsa-release.yml` to enforce `SOURCE_DATE_EPOCH` reproducible builds and verify SLSA provenance across wheel, sdist, and SBOM subjects.
- Added RFC 9116 `Expires` to `.well-known/security.txt`, removed stale `.github/workflows/ruff-autofix-once.yml`, scoped `scorecard.yml` top-level permissions to `contents: read`, and pinned `pip-licenses==5.5.5` and `zizmor==1.33.1`.

## [0.1.0] - 2026-11-26

### Added
- Normative `SE-*` YAML governance rule catalog across 16 software engineering domains, 9 language profiles, and 8 project governance profiles validated by Draft 2020-12 JSON Schemas.
- Deterministic Python verification, tamper-evident SHA-256 evidence store, CycloneDX SBOM and SLSA/Sigstore attestation verifiers, weighted gate scorer, and commit-bound Markdown/JSON reporting engine (`gencode-gov`).
- Six-phase coverage-led source security audit subsystem (`gencode_gov.security_audit`) across 19 attack classes with both deterministic single-process execution and OS-isolated multi-agent session orchestration (`gencode-gov audit`).
- Specialist agent role definitions (`agents/`), 10 portable `SKILL.md` packages (`skills/`), packaged model HTTP adapters, TSAR security-authority contract, and multi-platform CI workflows.
