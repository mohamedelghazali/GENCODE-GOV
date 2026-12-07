# GENCODE-GOV v1.0.0 Stable Release Qualification Report

- **Release Candidate Version:** `1.0.0` (`Development Status :: 5 - Production/Stable`)
- **Baseline `main` Commit:** `a875e8cbd2457c5be37770f687144f56b13f0294`
- **Reproducible Build Epoch (`SOURCE_DATE_EPOCH`):** `1764979200`
- **Qualification Verdict:** **`QUALIFIED_PRE_PUBLICATION`** (`10` `PASS`, `1` `BLOCKED`, `0` `FAIL`)
- **Companion Machine-Readable Report:** [release-qualification-v1.0.0.json](../../reports/examples/release-qualification-v1.0.0.json)
- **Release Notes:** [RELEASE_NOTES_v1.0.0.md](RELEASE_NOTES_v1.0.0.md)

## 1. Qualification Gate Summary

| Gate ID | Category | Status | Verified Evidence Summary |
| :--- | :--- | :--- | :--- |
| `REL-GATE-01` | `governance_and_traceability` | **`PASS`** | Canonical version `1.0.0` and `production`/`stable` lifecycle verified across `VERSION`, `pyproject.toml`, `src/gencode_gov/__init__.py`, `manifest/system.yaml`, `.gencode-gov/config.yaml`, and `.gencode-gov/project.yaml`. |
| `REL-GATE-02` | `reproducibility_and_artifact_integrity` | **`PASS`** | Bit-for-bit SHA-256 reproducibility verified across dual independent repository builds and unpacked `sdist -> wheel` rebuilds under `SOURCE_DATE_EPOCH=1764979200`. |
| `REL-GATE-03` | `installation_and_packaging` | **`PASS`** | Verified PEP 427 `RECORD` SHA-256 digests and bundled normative catalog (`47` `SE-*` rules, `15` Draft 2020-12 JSON Schemas, `7` manifest files, `9` language profiles, `8` project profiles) plus traversal-safe `sdist`. |
| `REL-GATE-04` | `installation_and_packaging` | **`PASS`** | Standalone wheel (`gencode_gov-1.0.0-py3-none-any.whl`) verified in an isolated `/tmp` virtualenv outside the source checkout with `GENCODE_GOV_ROOT` unset (`doctor`, `validate` across `47` rules, `project init`, `install`, `inspect`, fail-closed `assess`, SARIF 2.1.0 report, `audit run`, and `audit validate`). |
| `REL-GATE-05` | `installation_and_packaging` | **`PASS`** | Standalone sdist (`gencode_gov-1.0.0.tar.gz`) verified in an isolated `/tmp` virtualenv outside the source checkout with `GENCODE_GOV_ROOT` unset across the identical CLI and security-audit lifecycle. |
| `REL-GATE-06` | `functional_correctness` | **`PASS`** | Cryptographic lockfile zero-drift verification (`requirements.lock`, `requirements-dev.lock`), `1,478` unit/property/integration tests passing at `100.00%` statement coverage (`10,053 / 10,053` statements), strict `mypy`, Ruff, and schema/rule/skill parity checks passed. |
| `REL-GATE-07` | `security_and_fail_closed` | **`PASS`** | Verified all `20` GitHub Actions workflows enforce least-privilege permissions and zero `|| true` error masks; `Protect main` Ruleset enforces conversation resolution and `12` required status checks across Linux, macOS, and Windows; Bandit, Semgrep, Trivy, Gitleaks, `zizmor`, and real pinned `TSAR` E2E verification passed. |
| `REL-GATE-08` | `documentation_and_onboarding` | **`PASS`** | Verified all `10` canonical release, installation, onboarding, compatibility, versioning, and IETF RFC 9116 security disclosure documents. |
| `REL-GATE-09` | `reproducibility_and_artifact_integrity` | **`PASS`** | Generated CycloneDX SBOM (`gencode_gov-1.0.0-sbom.cdx.json`) via `syft@v1.56.0` and verified commit-bound SBOM persistence in `supply-chain-e2e.yml`. |
| `REL-GATE-10` | `reproducibility_and_artifact_integrity` | **`PASS`** | Generated and round-trip verified `SHA256SUMS` across the built wheel, sdist, and CycloneDX SBOM artifacts. |
| `REL-GATE-11` | `governance_and_traceability` | **`BLOCKED`** | Public `v1.0.0` Git tag, GitHub Release SLSA provenance (`multiple.intoto.jsonl`), keyless Sigstore bundles (`*.sigstore.json`), and PyPI publication are intentionally withheld pending explicit maintainer authorization ([COMPATIBILITY.md](../../COMPATIBILITY.md)). |

## 2. Reproducible Release Artifact Checksums (`SHA256SUMS`)

```text
d8829af0611046a4561f6d4d1960172b21bf41e3342d684104f4251c604cc82d  gencode_gov-1.0.0-py3-none-any.whl
8317bd9fed8b256c844a59925e4cc26913d02c7aedf4eae6caf2cf391f6de632  gencode_gov-1.0.0.tar.gz
830da6106c69e9891d566e35d8feaadcbcbdf69e42d71b346e7dd46d5973e7c8  gencode_gov-1.0.0-sbom.cdx.json
```

## 3. Documented Remaining Limitations

1. **Pre-Publication Provenance Boundary (`REL-GATE-11` — `BLOCKED` until tag push):** While `.github/workflows/slsa-release.yml` is hardened with `SOURCE_DATE_EPOCH=1764979200` and `slsa-verifier@v2.7.1` verification across wheel, sdist, and SBOM subjects, currently published GitHub Release assets remain at `SLSA Build L0` until PR merge and maintainer-authorized push of tag `v1.0.0`.
2. **OS Kernel Isolation Asymmetry (By Design):** Core governance and all `11` deterministic `gencode-gov audit` subcommands are CI-verified on Linux, macOS, and Windows (`Python 3.11`–`3.13`), while Linux kernel network-namespace sandboxing (`bwrap` / `unshare -r --net`) fails closed to `BLOCKED` on macOS (`rlimit-only`) and Windows.
3. **External `TSAR` SAST Dependency & Single-Maintainer Operations:** `TSAR >= 1.1.0` is verified end-to-end in `tsar-e2e.yml`, but resolves fail-closed to `BLOCKED` where `TSAR` is not installed locally; repository triage and `CODEOWNERS` operate under single-maintainer ownership (`@mohamedelghazali`).
