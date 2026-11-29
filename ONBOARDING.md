# Enterprise Onboarding & CI Integration — GENCODE-GOV

This guide provides a **6-step enterprise adoption and CI merge-gate workflow** for governing repositories with GENCODE-GOV. Missing tools, unverified evidence, or invalid configurations resolve **fail-closed (`BLOCKED`)**.

---

## Step 1: Reproducible, SHA-256 Hash-Locked Installation

Use Python `3.11`–`3.13` in an isolated virtual environment and install from the SHA-256 hash-locked dependency files ([requirements.lock](requirements.lock) and [requirements-dev.lock](requirements-dev.lock)):

**Linux / macOS (Bash):**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install --require-hashes -r requirements.lock
pip install --no-deps .
gencode-gov version --json
gencode-gov doctor
gencode-gov validate
```

**Windows (PowerShell):**

```powershell
Set-Location GENCODE-GOV
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install --require-hashes -r requirements.lock
pip install --no-deps .
gencode-gov version --json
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

1. Initialize `.gencode-gov/project.yaml`:
   ```bash
   gencode-gov init --project .
   ```
2. Configure `.gencode-gov/project.yaml` for your repository:
   - `profile`: `baseline`, `strict`, or `regulated`
   - `freshness`: commit-bound evidence validity windows
   - `architecture_contract`: layer dependency boundaries and prohibited patterns
   - `waivers`: time-bounded exceptions with owner, justification, and expiration date (expired waivers fail-closed)

---

## Step 4: Evidence Generation & Human-Review Attestations

Rules requiring human judgment (such as `SE-ARC-001`) demand **commit-bound human-review attestations** recorded via `gencode-gov attest`:

```bash
gencode-gov attest . --rule SE-ARC-001 --reviewer "Jane Doe <jane.doe@example.com>" --role "staff-architect" --rationale "Reviewed ADR-012 trust boundaries and failure modes against HEAD." --artifact .gencode-gov/project.yaml --expires-days 30
```

- **Required flags:**
  - `--rule`: repeatable `SE-*` rule ID (e.g., `SE-ARC-001`)
  - `--reviewer`: human reviewer identity (2–128 chars; enforced with anti-bot/agent guards)
  - `--role`: approver role (2–128 chars)
  - `--rationale`: review justification (10–4000 chars)
- **Optional inputs:**
  - `project`: target project directory (default `.`)
  - `--artifact`: relative path to an artifact whose SHA-256 hash is recorded in the attestation
  - `--expires-days`: validity window in days (1–90, default `30`)
  - `--commit`: 40-char commit SHA (default `HEAD`)
  - `--json`: emit machine-readable JSON output

> **Integrity Evidence vs. Cryptographic Digital Signatures:** `gencode-gov attest` records SHA-256 artifact hashes and `commit_sha` integrity evidence bound to the reviewed commit, not asymmetric cryptographic digital signatures (there is no asymmetric key signing in `attestation.py`).

- Attestations are bound to the target commit SHA (`commit_sha`) and expire automatically after `--expires-days`.
- Bot, AI, or automated reviewer identities are explicitly rejected by anti-bot/agent validation.

---

## Step 5: Deterministic Assessment & Multi-Format Reporting

Run a full fail-closed assessment and generate audit-ready reports:

```bash
gencode-gov assess . --json
gencode-gov report . --format json --output .gencode-gov/reports/report.json
gencode-gov report . --format sarif --output .gencode-gov/reports/gate.sarif
gencode-gov report . --format markdown --output .gencode-gov/reports/summary.md
```

- Exit code `0` (`PASS`) allows merge; non-zero (`FAIL` / `BLOCKED`) blocks merge.
- Reports are written to `.gencode-gov/reports/` in Markdown, JSON, and SARIF formats.

---

## Step 6: CI Merge-Gate Workflow (GitHub Actions)

Add `.github/workflows/gencode-gov-gate.yml` to your repository using SHA-pinned third-party Actions and least-privilege `permissions`:

```yaml
name: GENCODE-GOV Merge Gate

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  governance-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false

      - name: Set up Python
        uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"

      - name: Install hash-locked GENCODE-GOV
        run: |
          python -m pip install --upgrade pip
          pip install --require-hashes -r requirements.lock
          pip install --no-deps .

      - name: Run GENCODE-GOV Gate
        run: gencode-gov assess .

      - name: Generate Governance Reports
        if: always()
        run: |
          mkdir -p .gencode-gov/reports
          gencode-gov report . --format json --output .gencode-gov/reports/report.json
          gencode-gov report . --format sarif --output .gencode-gov/reports/gate.sarif

      - name: Upload Governance Reports
        if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4
        with:
          name: gencode-gov-reports
          path: .gencode-gov/reports/
```

---

## Multi-Repository Rollout Playbook

1. **Phase 1 — Pilot (`baseline`):** Run `gencode-gov assess` in CI reporting mode and resolve schema/tooling gaps.
2. **Phase 2 — Strict Enforcement (`strict`):** Enable required merge-gate checks and **commit-bound human-review attestations** (`gencode-gov attest . --rule SE-ARC-001 --reviewer "..." --role "..." --rationale "..."`).
3. **Phase 3 — Regulated Scale (`regulated`):** Enforce full architecture contracts, zero expired waivers, and automated SARIF archival across all production repositories.
