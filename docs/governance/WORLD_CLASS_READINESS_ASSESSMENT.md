# World-Class Readiness Assessment & Standards Traceability

**Repository:** `mohamedelghazali/GENCODE-GOV`  
**Version Evaluated:** `0.1.0` (`Development Status :: 4 - Beta`)  
**Scope:** Independent engineering, cross-platform runtime, supply-chain, packaging, and standards traceability audit

> **Non-Certification Notice:** The standards mappings in this document record verifiable repository implementation evidence, automated CI checks, and explicit gaps. They are informative engineering traceability records and do **not** constitute formal third-party certification, accreditation, audit attestation, or regulatory compliance.

## 1. Cross-Platform Security Audit Runtime & Isolation Matrix

GENCODE-GOV strictly separates **deterministic static governance and audit operations** from **OS-dependent kernel process/network sandboxing** (`src/gencode_gov/security_audit/sandbox.py`). Neither macOS nor Windows is treated as providing Linux-equivalent kernel namespace isolation; unsupported isolation capabilities consistently return explicit `BLOCKED` outcomes.

| `gencode-gov audit` Subcommand / Mode | Deterministic vs. OS-Isolated | Linux (`ubuntu-latest`) | macOS (`macos-latest`) | Windows (`windows-latest`) |
| :--- | :--- | :--- | :--- | :--- |
| `runtimes` | Deterministic PATH/adapter probe | `PASS` (exit `0`, CI verified) | `PASS` (exit `0`, CI verified) | `PASS` (exit `0`, CI verified) |
| `plan` | Deterministic AST/file recon | `PASS` (exit `0`, CI verified) | `PASS` (exit `0`, CI verified) | `PASS` (exit `0`, CI verified) |
| `run` (`single_process_deterministic`) | Deterministic 19-class static hunt; dynamic PoC checks use `SandboxExecutor` | `PASS` on static checks; dynamic PoC uses `bwrap`/`unshare -r --net` or fails closed to `BLOCKED` | `PASS` on static checks (CI verified); network-isolated dynamic PoC resolves fail-closed to `BLOCKED` | `PASS` on static checks (CI verified); all `SandboxExecutor` checks resolve fail-closed to `BLOCKED` |
| `run` (`--sandbox-mode required`) | Requires Linux kernel network namespace (`can_enforce_full_sandbox`) | `PASS` only when `bwrap` or `unshare -r --net` succeeds; otherwise `BLOCKED` (exit `1`) | Fail-closed `BLOCKED` (exit `1`, CI verified) | Fail-closed `BLOCKED` (exit `1`, CI verified) |
| `run` (`multi_agent_independent_sessions`) | Subprocess worker orchestration (`pid != os.getpid()`) | Verified in CI (`python-isolated-worker`); dynamic PoC sandbox fails closed if userns restricted | Subprocess sessions supported (`rlimit-only`); no Linux kernel netns (`BLOCKED` if required) | Subprocess sessions supported without POSIX `rlimits`; `SandboxExecutor` checks `BLOCKED` |
| `resume` | Checkpoint-bound multi-agent resume | Fail-closed (`exit 1`) without valid checkpoint | Fail-closed (`exit 1`, CI verified) without valid checkpoint | Fail-closed (`exit 1`, CI verified) without valid checkpoint |
| `validate` | Deterministic Draft 2020-12 schema + invariant validation | `PASS` (exit `0`, CI + wheel verified) | `PASS` (exit `0`, CI verified) | `PASS` (exit `0`, CI verified) |
| `status` & `coverage` | Deterministic ledger integrity & completeness summary | `PASS` (exit `0`, CI verified) | `PASS` (exit `0`, CI verified) | `PASS` (exit `0`, CI verified) |
| `verify-findings` | Static evidence check + `SandboxExecutor` for dynamic PoCs | Static `PASS` (CI verified); dynamic PoC sandboxed or `BLOCKED` | Static `PASS` (CI verified); network-isolated PoC `BLOCKED` | Static `PASS` (CI verified); bounded PoC `BLOCKED` |
| `report`, `compare`, `reassess` | Deterministic Markdown/JSON rendering & commit/ledger delta | `PASS` (exit `0`, CI verified) | `PASS` (exit `0`, CI verified) | `PASS` (exit `0`, CI verified) |

## 2. SLSA v1.0 Supply-Chain Assurance Assessment

Evaluated against the official **SLSA v1.0 Build Track** specification:

- **Substantiated Level for Currently Published Releases: `SLSA Build Level 0 (Build L0)`.** Inspection of GitHub Releases shows the legacy `v0.1.0` release (`commit f5f02f8`) distributes only GitHub auto-generated source archives (`zip`, `tar.gz`) without attached wheel/sdist packages, Sigstore bundles (`*.sigstore.json`), or SLSA provenance (`multiple.intoto.jsonl`). Under SLSA v1.0 (`Distribute provenance`), compliance cannot be claimed on the basis of workflow existence alone.
- **Configured Release Pipeline Capability: `SLSA Build L3-Capable Provenance Workflow` (`.github/workflows/slsa-release.yml`).** On `v*` tags, `slsa-release.yml` builds wheel/sdist artifacts from SHA-256 hash-locked dependencies, generates a CycloneDX SBOM (`syft@v1.56.0`), signs artifacts via keyless GitHub OIDC (`cosign@v3.1.4`), invokes `slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@v2.1.0` (`compile-generator: true`) in an isolated ephemeral VM whose Fulcio OIDC signing identity is inaccessible to the `build` job, attaches `multiple.intoto.jsonl` to a draft release, and runs `slsa-verifier@v2.7.1` across `dist/*.whl`, `dist/*.tar.gz`, and `dist/source-sbom.cdx.json` before `gencode-gov verify . --domain supply-chain` and `release-attestations`.
- **Pipeline Boundaries Documented:** (1) `generator_generic_slsa3.yml@v2.1.0` emits an SLSA Provenance `v0.2` predicate (`slsa-verifier` verified; native `v1.0` predicate consumers require `v0.2` support); (2) in the Generic Generator model, `build` runs in a caller-defined job (`go install` over network, `actions/upload-artifact` handoff) rather than a hermetic builder container; (3) `Build L3` artifact attainment takes effect only when a post-consolidation `v*` draft release passes `verify` and is published with `multiple.intoto.jsonl` attached.

## 3. International Standards Traceability Matrices

### 3.1 NIST SP 800-218 (SSDF v1.1)

| Requirement ID | Implementation Location | Verification Method | Evidence / CI Check | Status | Remaining Limitation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **PO.1.1 / PO.3.1** (Define security & toolchain criteria) | `manifest/`, `rules/` (`47` `SE-*` rules), `system/gates.yaml`, [AGENTS.md](../../AGENTS.md) | Schema + manifest validation | `gencode-gov validate` (`ci.yml`, `self-test.yml`) | **Implemented** | External `TSAR` SAST binary not bundled in public CI (`BLOCKED`) |
| **PO.3.2 / PW.4.1** (Pinned dependencies & lockfiles) | `requirements.lock`, `requirements-dev.lock`, `scripts/dependencies/lock_dependencies.py` | `--require-hashes --no-deps` install + OSV/pip audit | `security.yml` (`Dependency audit`), `installation-test.yml` | **Implemented** | `go install` in `slsa-release.yml` relies on Go sumdb rather than vendored Go source |
| **PS.1.1 / PS.2.1** (Protect code & verify commits) | `.github/CODEOWNERS`, `.github/workflows/*.yml` (`contents: read`, SHA-pinned actions), `src/gencode_gov/evidence/` | Workflow AST scan (`zizmor`), SHA-256 commit-bound `EvidenceStore` | `security.yml` (`zizmor`), `ci.yml`, `self-test.yml` | **Implemented** | Single-maintainer `CODEOWNERS` (`@mohamedelghazali`) |
| **PS.3.1 / PS.3.2** (Archive & release provenance / SBOM) | `.github/workflows/slsa-release.yml`, `.github/workflows/supply-chain-e2e.yml`, `src/gencode_gov/evidence/supply_chain.py` | `syft` CycloneDX commit binding + `slsa-verifier` + `cosign` | `supply-chain-e2e.yml` (every PR); `slsa-release.yml` (on `v*` tags) | **Partial** | Published `v0.1.0` release predates attached wheel/provenance assets (`Build L0` published) |
| **PW.1.1 / PW.5.1** (Secure design & fail-closed defaults) | `src/gencode_gov/assessment/gates.py`, `src/gencode_gov/security_audit/sandbox.py`, `validators.py` | `O_NOFOLLOW`, `dir_fd`, `rlimits`, path confinement, `BLOCKED` state | `pytest --cov-fail-under=100`, tampering tests in `security.yml` | **Implemented** | Full kernel network-namespace isolation is Linux-only |
| **PW.7.2 / PW.8.1** (Automated static, dynamic & property testing) | `tests/` (`1,477` unit + Hypothesis property + integration tests), `src/gencode_gov/security_audit/` | Ruff, strict `mypy`, Bandit, Semgrep, Trivy, Gitleaks, `pytest` | `ci.yml`, `security.yml`, `unit-tests.yml`, `integration-tests.yml` | **Implemented** | Continuous OSS-Fuzz / Atheris fuzzing harness not configured |
| **RV.1.1 / RV.1.2 / RV.2.2** (Vulnerability intake, triage & remediation) | [SECURITY.md](../../SECURITY.md), [VULNERABILITY_RESPONSE.md](../VULNERABILITY_RESPONSE.md), `.well-known/security.txt`, `gencode-gov audit reassess` | RFC 9116 field check, link validation, reassessment delta tests | `gencode-gov validate`, `installation-test.yml` (`audit reassess`) | **Implemented** | Single-maintainer business-day SLA (`3` days ack), not 24/7 PSIRT |

### 3.2 OWASP SAMM v2.1

| Requirement ID | Implementation Location | Verification Method | Evidence / CI Check | Status | Remaining Limitation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **G-PC** (Governance — Policy & Compliance) | `rules/` (`16` domains), `projects/` (`8` profiles), `system/charter.yaml`, `standards/` | Draft 2020-12 JSON Schema & cross-reference validation | `ci.yml` (`Validate`), `compliance-references.yml` | **Implemented** | Standards mappings are informative, not accredited audits |
| **D-TA / D-SR** (Design — Threat Assessment & Security Requirements) | `SECURITY_AGENTS.md`, `src/gencode_gov/security_audit/taxonomy.py` (`19` attack classes), `rules/software-security/` | Taxonomy completeness & agent-boundary tests | `security.yml` (`Tampering and bypass tests`), `ci.yml` | **Implemented** | Project-specific threat models require human attestation (`SE-*` `BLOCKED` until attested) |
| **I-SB / I-SD** (Implementation — Secure Build & Deployment) | `pyproject.toml`, `requirements*.lock`, `.github/workflows/slsa-release.yml` | Hash-verified lockfile build, wheel smoke test, OIDC signing | `installation-test.yml`, `release-validation.yml`, `slsa-release.yml` | **Partial** | Standalone wheel catalog commands outside checkout require `GENCODE_GOV_ROOT`; no PyPI GA release yet |
| **V-AA / V-RT / V-ST** (Verification — Architecture, Requirements & Security Testing) | `src/gencode_gov/verifiers/`, `src/gencode_gov/security_audit/`, `src/gencode_gov/evidence/attestation.py` | Cycle check (`SE-ARC-002`), `100%` coverage `pytest`, Bandit/Semgrep/Trivy | `ci.yml`, `security.yml`, `self-test.yml` | **Implemented** | Deep SAST gate delegates to optional external `TSAR` engine |
| **O-IM / O-EM** (Operations — Incident Management & Environment Hardening) | [SECURITY.md](../../SECURITY.md), [VULNERABILITY_RESPONSE.md](../VULNERABILITY_RESPONSE.md), `gencode-gov drift` | Drift evaluation & disclosure runbook validation | `self-test.yml` (`gencode-gov drift --no-persist`), `gencode-gov validate` | **Implemented** | Maintainer-operated intake (GitHub Private Vulnerability Reporting + email) |

### 3.3 SLSA v1.0 (Build Track)

| Requirement ID | Implementation Location | Verification Method | Evidence / CI Check | Status | Remaining Limitation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Choose Appropriate Build Platform** | `.github/workflows/slsa-release.yml` (GitHub-hosted `ubuntu-latest` + `slsa-github-generator`) | Workflow YAML & `zizmor` validation | `infrastructure-validation.yml`, `security.yml` (`zizmor`) | **Implemented** | Relies on GitHub Actions hosted control plane root of trust |
| **Consistent / Scripted Build Process (L1)** | `.github/workflows/slsa-release.yml` (`python -m build --no-isolation` from `requirements-dev.lock`) | Automated wheel/sdist build & version match check | `installation-test.yml` (`wheel-install`), `release-validation.yml` | **Implemented** | Build step is network-enabled (`go install`), not hermetic |
| **Provenance Exists (Build L1)** | `.github/workflows/slsa-release.yml` (`provenance` job -> `multiple.intoto.jsonl`) | `slsa-verifier verify-artifact` on `*.whl`, `*.tar.gz`, SBOM | Configured in `slsa-release.yml` (`verify` job) | **Partial** | Emits SLSA Provenance `v0.2` predicate; only generated on `v*` tag runs |
| **Hosted Build & Authentic Provenance (Build L2)** | `generator_generic_slsa3.yml@v2.1.0` + Fulcio OIDC + Rekor transparency log | Cryptographic signature & `--source-uri` verification via `slsa-verifier@v2.7.1` | `slsa-release.yml` (`verify` job) + `cosign verify-blob` | **Partial** | Not yet distributed on a published post-consolidation release (`v0.1.0` has source archives only) |
| **Isolated Build & Unforgeable Key (Build L3)** | Reusable workflow `generator_generic_slsa3.yml@v2.1.0` (`compile-generator: true`) in separate ephemeral VM | OIDC `job_workflow_ref` isolation verified by `slsa-verifier` | `slsa-release.yml` (`provenance` & `verify` jobs) | **Partial** | Generic generator attests subject digests from caller `build` job; current published release is `Build L0` |
| **Distribute Provenance to Consumers** | `.github/workflows/slsa-release.yml` (`attach-provenance` job) | Draft release asset upload + `SupplyChainAttestationRunner` | Verified inside `slsa-release.yml` prior to draft promotion | **Not Implemented (Published Release)** | Draft release must be cut and published for a new `v*` tag to move published artifacts from `Build L0` to `Build L3` |
| **Source / Dependencies Tracks** | `.github/dependabot.yml`, `requirements*.lock` | Hash-pinned lockfiles + PR branch checks | `security.yml`, `ci.yml` | **Not Applicable** | SLSA v1.0 defines stable levels only for the Build track |

### 3.4 OpenSSF Scorecard Checks

| Requirement ID | Implementation Location | Verification Method | Evidence / CI Check | Status | Remaining Limitation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Binary-Artifacts** | `.gitignore`, source-only tree (only SVG/PNG branding assets under `assets/branding/`) | Git tree inspection & Trivy filesystem scan | `security.yml` (`Trivy`), `gencode-gov validate` | **Implemented** | None (`0` compiled executables or archives tracked) |
| **Branch-Protection & Code-Review** | `.github/CODEOWNERS`, `.github/PULL_REQUEST_TEMPLATE.md`, `56` required/PR status checks | GitHub branch ruleset & PR workflow gates | `CI gate`, `Security gate`, `GENCODE-GOV governs itself` on PR #164 | **Partial** | Single maintainer (`@mohamedelghazali`) limits independent 2-person human review |
| **CI-Tests** | `.github/workflows/ci.yml`, `installation-test.yml`, `integration-tests.yml`, `self-test.yml` | `pytest --cov-fail-under=100` across Python `3.11`–`3.13` & 3 OSes | `56/56` passing checks on PRs | **Implemented** | External cloud agent CLIs are contract-tested, not live-API executed |
| **Dangerous-Workflow & Token-Permissions** | All `20` workflows in `.github/workflows/*.yml` (`permissions: contents: read`, no `pull_request_target` code exec) | Static workflow analysis via `zizmor==1.33.1` | `security.yml` (`Workflow security (zizmor)`) | **Implemented** | Stale `ruff-autofix-once.yml` (`contents: write`) removed in PR #164 |
| **Dependency-Update-Tool & Pinned-Dependencies** | `.github/dependabot.yml`, 40-char SHA-pinned GitHub Actions, SHA-256 `requirements*.lock` | `zizmor`, `pip install --require-hashes --no-deps` | `ci.yml`, `security.yml` (`pip-licenses==5.5.5`, `zizmor==1.33.1`) | **Partial** | `generator_generic_slsa3.yml@v2.1.0` uses version tag as required by `slsa-verifier`; `go install` uses version tags |
| **Fuzzing** | `tests/` (Hypothesis property-based tests on schemas/parsers/scoring) | Automated Hypothesis property runs in `pytest` | `ci.yml` (`pytest`) | **Partial** | Property-tested via Hypothesis, but not enrolled in OSS-Fuzz continuous C/Python fuzzing |
| **License & Security-Policy** | `LICENSE` (MIT), [SECURITY.md](../../SECURITY.md), `.well-known/security.txt`, [VULNERABILITY_RESPONSE.md](../VULNERABILITY_RESPONSE.md) | License inventory (`pip-licenses`) & doc validation | `security.yml` (`License inventory`), `gencode-gov validate` | **Implemented** | None |
| **Packaging & Signed-Releases** | `pyproject.toml`, `.github/workflows/slsa-release.yml` (`cosign sign-blob` + SLSA provenance) | Wheel build + smoke test (`installation-test.yml`) | `installation-test.yml` (`wheel-install`), `slsa-release.yml` | **Partial** | Not yet published to PyPI; published `v0.1.0` GitHub Release lacks attached signed wheel/provenance |
| **SAST & Vulnerabilities** | `.github/workflows/security.yml` (Bandit, Semgrep, Trivy, Gitleaks, lockfile audit) | Mandatory `Security gate` on every PR | `security.yml` (`Security gate`) | **Implemented** | CodeQL GitHub Action is not separately enabled alongside Semgrep/Bandit/Trivy |

### 3.5 IETF RFC 9116 (`security.txt`)

| Requirement ID | Implementation Location | Verification Method | Evidence / CI Check | Status | Remaining Limitation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **RFC 9116 §2.5.3 `Contact` (REQUIRED)** | `.well-known/security.txt` (`Contact: mailto:m.elghazalisediki@gmail.com`) | Direct file & URI syntax inspection | Committed in `e748ab3`; reconciled with [SECURITY.md](../../SECURITY.md) | **Implemented** | Email + GitHub Private Vulnerability Reporting in `SECURITY.md` |
| **RFC 9116 §2.5.5 `Expires` (REQUIRED)** | `.well-known/security.txt` (`Expires: 2027-11-01T00:00:00.000Z`, `< 1` year horizon) | ISO 8601 / RFC 3339 UTC timestamp check | Committed in `e748ab3` | **Implemented** | Must be rotated prior to `2027-11-01` |
| **RFC 9116 §2.5.8 `Preferred-Languages`** | `.well-known/security.txt` (`Preferred-Languages: en, ar, fr`) | Language tag syntax inspection | Committed in `.well-known/security.txt` | **Implemented** | None |
| **RFC 9116 §2.5.2 / §2.5.4 / §2.5.7 (`Canonical`, `Encryption`, `Policy`)** | Policy documented in [SECURITY.md](../../SECURITY.md) | Repository inspection | `gencode-gov validate` | **Partial** | Optional fields (`Canonical`, `Policy`, PGP `Encryption` key) omitted |
| **RFC 9116 §3 (`/.well-known/security.txt` HTTPS Web Origin)** | `.well-known/security.txt` in Git repository | Repository structure check | `infrastructure-validation.yml` | **Not Applicable (CLI/Library Repo)** | GENCODE-GOV is a local CLI/library repository, not a hosted web origin serving `text/plain` over HTTPS |

### 3.6 OASIS SARIF v2.1.0

| Requirement ID | Implementation Location | Verification Method | Evidence / CI Check | Status | Remaining Limitation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SARIF §3.13.2 `version` & §3.13.3 `$schema`** | `src/gencode_gov/reporting/sarif_reporter.py` (`version: "2.1.0"`, `sarif-2.1.0.json` schema URI) | Unit test assertions on `SarifReporter.to_sarif()` | `ci.yml` (`pytest` `100%` coverage) | **Implemented** | None |
| **SARIF §3.14 `runs[]` & §3.18–3.19 `tool.driver` (`rules[]`)** | `src/gencode_gov/reporting/sarif_reporter.py` (`name: "GENCODE-GOV"`, `version`, `informationUri`, `rules[]` with `id`, `shortDescription`, `properties.tags`) | Unit tests & CLI `--format sarif` dispatch (`cli.py`, `cli_extensions.py`) | `ci.yml` (`pytest`) | **Implemented** | `gencode-gov report --format sarif` exports governance assessments; `gencode-gov audit --format` outputs JSON/Markdown |
| **SARIF §3.27 `results[]` (`ruleId`, `level`, `message`, `locations`)** | `src/gencode_gov/reporting/sarif_reporter.py` (`FAIL` -> `"error"`, `BLOCKED` -> `"warning"`, `.gencode-gov/project.yaml` artifact URI) | Unit test verification of status-to-level mapping & `PASS`/`NOT_APPLICABLE` filtering | `ci.yml` (`pytest`) | **Implemented** | Rule results anchor to `.gencode-gov/project.yaml` rather than line-level source spans |
| **SARIF §3.20 `invocations[]` & `versionControlProvenance`** | Commit SHA stored in companion JSON/evidence (`EVID-GENCODE-GOV-*.json`), not SARIF `versionControlProvenance` | Code inspection (`sarif_reporter.py`, 97 lines) | Documented in [ONBOARDING.md](../../ONBOARDING.md) | **Partial** | Optional `invocations` and `versionControlProvenance` objects are not populated in SARIF output |

## 4. Wheel Packaging Assessment & Standalone Distribution Roadmap

### Current Release Lifecycle Assessment (`0.1.0` Beta)
- **What Works Standalone Today from a Built Wheel (`dist/*.whl`):** `gencode-gov version`, `gencode-gov project init` (all `8` profiles via bundled `gencode_gov/resources/project_templates/`), `gencode-gov install` (via bundled `gencode_gov/resources/agent_pack/`), and `gencode-gov audit runtimes`. With `GENCODE_GOV_ROOT` pointing to a framework checkout, `gencode-gov doctor`, `gencode-gov audit` (`plan`, `run`, `validate`, `status`, `coverage`, `verify-findings`, `report`, `compare`, `reassess`), `inspect`, `verify`, `assess`, and `report` all work from an installed wheel (hardened in commit `39849cc` by updating `validators._schemas_dir()` to honor `GENCODE_GOV_ROOT` and verified in `installation-test.yml` `wheel-install`).
- **Why `rules/`, `manifest/`, and `schemas/` Were Not Duplicated Inside `src/gencode_gov/` in PR #164:**
  1. **Single-Source-of-Truth Integrity:** `rules/` (`47` YAML files), `manifest/` (`7` YAML files), `schemas/` (`15` JSON Schemas), `system/` (`4` YAML policies), and `languages/` (`9` profiles) live at the repository root; `setuptools` (`where = ["src"]`) rejects parent-directory (`../`) `package-data` globs, so bundling them without a custom build backend would require duplicating `80+` normative files inside `src/gencode_gov/resources/`, creating high drift risk.
  2. **Frozen Contract Tests:** Existing unit tests (`tests/unit/test_config_manifest.py`, `tests/unit/test_coverage_config_logging.py`, `tests/unit/cli/test_project_init.py`) explicitly assert that `find_repo_root()` raises `ManifestError` when `manifest/index.yaml` is absent from ancestor directories and that `_project_template_root()` falls back when `_repo_root()/schemas/` is absent.
  3. **Repository-Only Validation Boundary:** `gencode-gov validate` imports `scripts.validation.validate_all`, which audits repository-root documentation, workflows, examples, and skill parity rather than an end-user project.

### Actionable Standalone Packaging Roadmap (`0.2.0` / `1.0.0`)
1. **Build-Time Catalog Staging (Zero Source Duplication):** Implement an in-tree PEP 517 `setuptools.build_meta` wrapper (`_build_backend.py`) that copies `manifest/`, `rules/`, `schemas/`, `system/`, `languages/`, and `projects/` into `build/lib/gencode_gov/_catalog/` during `build_wheel` without mutating the Git working tree.
2. **Dual-Mode Root Resolution (`find_catalog_root()` vs. `find_repo_root()`):** Keep `find_repo_root()` strict for framework self-governance while routing runtime loaders (`config.py`, `policies/loader.py`, `charter_loader.py`, `language_profile_loader.py`, `security_audit/validators.py`) through `find_catalog_root()`, checking `GENCODE_GOV_ROOT` -> ancestor checkout -> `importlib.resources.files("gencode_gov._catalog")`.
3. **CLI `doctor` & `validate` Mode Split:** Update `gencode-gov doctor` to report `mode: checkout` vs. `mode: standalone-wheel` (verifying bundled catalog integrity without requiring `README.md` or `AGENTS.md` in `site-packages`), and scope `gencode-gov validate` to validate `.gencode-gov/` project configs in standalone mode while reserving `--self` for framework repository validation.
4. **Standalone Wheel E2E Gate:** Extend `installation-test.yml` `wheel-install` to execute `gencode-gov doctor`, `inspect`, `assess`, and `audit run` in `/tmp` with `GENCODE_GOV_ROOT` unset and the source checkout deleted.

## 5. Remaining Limitations & Severity Summary

| Limitation | Category | Severity | Impact & Mitigation |
| :--- | :--- | :--- | :--- |
| **Published `v0.1.0` GitHub Release lacks wheel & SLSA provenance (`Build L0`)** | Supply Chain / Release | **Medium** | `slsa-release.yml` is hardened and ready, but consumers downloading from Releases do not receive `Build L3` provenance until a new `v*` tag draft release is verified and published. |
| **Standalone wheel requires `GENCODE_GOV_ROOT` for catalog commands** | Packaging / DX | **Medium** | `project init`, `install`, and `audit runtimes` work standalone; catalog/assessment commands require a checkout or `GENCODE_GOV_ROOT` until the Section 4 PEP 517 hook lands in `0.2.0`. |
| **External `TSAR` SAST binary not bundled in public CI** | Security Verification | **Medium** | `software-security` domain remains explicitly `BLOCKED` (never `PASS`) when `TSAR` is absent; repo itself is scanned by Bandit, Semgrep, Trivy, and Gitleaks in `security.yml`. |
| **Linux-only kernel network-namespace sandboxing** | Cross-Platform Isolation | **Low (By Design)** | macOS (`rlimit-only`) and Windows (no `rlimits`) run all deterministic governance and `audit` subcommands natively while failing `SandboxExecutor` network-isolated checks closed to `BLOCKED`. |
| **Single-maintainer ownership (`@mohamedelghazali`) & `0.1.0` Beta maturity** | Governance / Operations | **Low** | Documented transparently in [SECURITY.md](../../SECURITY.md) (`3`-business-day acknowledgement SLA) and `pyproject.toml` (`Development Status :: 4 - Beta`). |
| **External cloud agent CLIs verified at contract tier (`Tiers 2–4`)** | Ecosystem Integration | **Informational** | Documented in [COMPATIBILITY.md](../../COMPATIBILITY.md); proprietary vendor CLIs are not invoked with live API keys in public CI. |
