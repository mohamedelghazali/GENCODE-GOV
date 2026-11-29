# Enterprise Onboarding & CI Integration — GENCODE-GOV

This guide provides a **6-step enterprise adoption and CI merge-gate workflow** for governing repositories with GENCODE-GOV. Missing tools, unverified evidence, or invalid configurations resolve **fail-closed (`BLOCKED`)**.

---

## Step 1: Reproducible, SHA-256 Hash-Locked Installation

Use Python `3.11`–`3.13` in an isolated virtual environment and install from the SHA-256 hash-locked dependency files ([requirements.lock](requirements.lock) and [requirements-dev.lock](requirements-dev.lock)):

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes -r requirements.lock
python -m pip install --no-deps -e .
gencode-gov version
gencode-gov doctor
gencode-gov validate
```

- `gencode-gov doctor` verifies runtime, sandbox (`bwrap` / `unshare`), and tool readiness.
- `gencode-gov validate` validates schemas, rules, standards, and Markdown link integrity.

---

## Step 2: Governance Activation in Target Repositories

Stage the governance agent pack and Open Agent Skills into the target repository:

```bash
gencode-gov install --scope project --project .
npx skills add . --yes
```

- `gencode-gov install --scope project --project .` stages `.gencode-gov/agent-pack/`.
- `npx skills add` pins `.agents/skills/` and `skills-lock.json` with SHA-256 digests.
- **Important:** Staging files only reaches the `installed` tier in [COMPATIBILITY.md](COMPATIBILITY.md) — it never proves that an external AI coding agent discovered, loaded, or obeyed them. Only out-of-band `PASS` evidence on a clean commit reaches `verified`.

---

## Step 3: Profile, Architecture Contract, and Exception Configuration

Initialize the project governance profile and configure freshness, architecture boundaries, and expiring waivers:

```bash
gencode-gov project init --profile enterprise
```

Available profiles include `enterprise`, `api-service`, and `safety-critical`. Review and maintain:

- `.gencode-gov/config.yaml` — evidence freshness windows, runtime defaults, and fail-closed thresholds.
- `.gencode-gov/architecture-contracts.yaml` — allowed/forbidden module dependencies and boundary contracts.
- [system/policies/exceptions/registry.yaml](system/policies/exceptions/registry.yaml) — time-bounded, expiring waivers for **non-critical** rules only (critical security/integrity gates cannot be waived).

---

## Step 4: Out-of-Band Verification, Human Review Attestation, and Multi-Agent Audit

Run out-of-band verification against a clean 40-character Git `HEAD` `commit_sha`:

```bash
gencode-gov verify
gencode-gov audit run \
  --execution-mode multi_agent_independent_sessions \
  --runtime python-isolated-worker
gencode-gov attest
gencode-gov assess
```

- `gencode-gov verify` binds checks to the current clean `HEAD` commit.
- `multi_agent_independent_sessions` enforces OS-isolated worker processes (`pid != os.getpid()`) with distinct hunter and verifier `session_id`s (see [SECURITY_AGENTS.md](SECURITY_AGENTS.md) and [AGENTS.md](AGENTS.md)).
- `gencode-gov attest` records signed/structured human-review attestations for hybrid human-review rules.
- `gencode-gov assess` evaluates all gates and fails closed on `FAIL` or `BLOCKED`.

---

## Step 5: Tamper-Evident Evidence, CycloneDX SBOM, SLSA/Sigstore, and Reporting

All gate outputs are written as tamper-evident records under `.gencode-gov/evidence/` (`EVID-GENCODE-GOV-*.json`) pinned to the exact 40-char `commit_sha` and SHA-256 file digests.

- **CycloneDX SBOM Commit Binding:** SBOM artifacts (`json` / `xml`) bind `gencode-gov:commit-sha` and `gencode-gov:generator` metadata to the audited commit.
- **SLSA / Sigstore Verification:** Supply-chain verifiers (`syft`, `slsa-verifier`, `cosign`) are invoked when configured and resolve fail-closed to `BLOCKED` if missing.
- **Multi-Format Reporting:** Generate reports in `json`, `markdown`, `html`, and `sarif` under `.gencode-gov/reports/` for CI annotations and audit archives.

---

## Step 6: GitHub Actions Pull-Request Gate & Phased Enterprise Rollout

### Copy-Pasteable GitHub Actions PR Gate

Per `SE-DEV-002`, pin every GitHub Action to an immutable 40-character commit SHA and block merge on `FAIL` or `BLOCKED`:

```yaml
name: gencode-gov-pr-gate

on:
  pull_request:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  governance-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@<40-char-commit-sha>

      - name: Set up Python 3.12
        uses: actions/setup-python@<40-char-commit-sha>
        with:
          python-version: "3.12"

      - name: Install hash-locked GENCODE-GOV
        run: |
          python -m pip install --require-hashes -r requirements.lock
          python -m pip install --no-deps -e .

      - name: Run doctor, validate, verify, and assess
        run: |
          gencode-gov doctor
          gencode-gov validate
          gencode-gov verify
          gencode-gov audit run \
            --execution-mode multi_agent_independent_sessions \
            --runtime python-isolated-worker
          gencode-gov assess --format sarif --output .gencode-gov/reports/gate.sarif

      - name: Upload evidence and reports
        if: always()
        uses: actions/upload-artifact@<40-char-commit-sha>
        with:
          name: gencode-gov-artifacts
          path: |
            .gencode-gov/evidence/
            .gencode-gov/reports/
```

### Phased Enterprise Rollout Path

1. **Phase 1 — Visibility:** Deploy `gencode-gov doctor`, `gencode-gov validate`, and `gencode-gov assess` as non-blocking PR checks while teams baseline `.gencode-gov/architecture-contracts.yaml` and reports.
2. **Phase 2 — Evidence Closure:** Enable `multi_agent_independent_sessions`, `gencode-gov attest` for hybrid rules, and time-bounded waivers in [system/policies/exceptions/registry.yaml](system/policies/exceptions/registry.yaml).
3. **Phase 3 — Enforced Branch Protection:** Require the `gencode-gov-pr-gate` status check on protected branches so `FAIL` or `BLOCKED` blocks merge automatically.

See also: [COMPATIBILITY.md](COMPATIBILITY.md), [SECURITY.md](SECURITY.md), and [SECURITY_AGENTS.md](SECURITY_AGENTS.md).
