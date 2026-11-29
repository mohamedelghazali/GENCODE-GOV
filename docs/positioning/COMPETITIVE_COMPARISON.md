# Ecosystem Positioning & Objective Comparison

This document provides a technical, non-promotional comparison between **GENCODE-GOV** and adjacent open standards, policy engines, static analysis tools, supply-chain frameworks, and Git hook orchestrators. All comparisons reflect documented architectural capabilities and primary use cases rather than synthetic benchmarks.

---

## 1. Summary Comparison Matrix

| Tool / Standard | Primary Architectural Layer | Portable AI Agent Guidance | Out-of-Band Multi-Domain Gate Engine | Commit-Pinned SHA-256 Evidence Ledger | Separation-of-Duties Security Audit | Relationship to GENCODE-GOV |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **GENCODE-GOV** | Multi-domain AI engineering governance & commit-pinned verification | Yes — native [AGENTS.md](../../AGENTS.md) & 10 `SKILL.md` packs | Yes — 16 `SE-*` domains, 47 active rules, 15 Draft 2020-12 JSON Schemas | Yes — `.gencode-gov/evidence/` commit-pinned ledger | Yes — OS-isolated `verifier_id != discovery_provenance.agent_id` | Core framework |
| **AGENTS.md & Agent Skills (`SKILL.md`)** | Declarative instruction & progressive-disclosure skill standards | Yes — defines the open formats ([agents.md](https://agents.md/), [agentskills.io](https://agentskills.io/specification)) | No — instruction and skill packaging standard only | No | No | **Implemented natively** by GENCODE-GOV |
| **Semgrep Community Edition** | Polyglot AST pattern matching & SAST ([docs](https://docs.semgrep.dev/getting-started/quickstart-ce)) | No | Single-domain focus (SAST / code patterns across 30+ languages) | No (outputs SARIF / JSON findings) | No | **Complementary SAST engine** (`GENCODE-GOV` delegates SAST authority to TSAR / SARIF scanners under `SE-SEC-GOV-001`) |
| **Open Policy Agent (OPA) / Conftest** | General-purpose Rego policy engine ([docs](https://openpolicyagent.org/docs)) | No | Policy-as-code engine (Kubernetes, Terraform, runtime API admission) | No | No | **Complementary in CI** for infrastructure & runtime admission policies |
| **OpenSSF Scorecard & SLSA Provenance** | Repo security posture checks ([scorecard.dev](https://scorecard.dev/)) & build provenance ([slsa.dev](https://slsa.dev/spec/v1.0/verifying-artifacts)) | No | Posture scoring & artifact provenance specification | Build-level attestations (in-toto / SLSA) | Build-time provenance separation | **Complementary** (`GENCODE-GOV` re-verifies SLSA provenance & Sigstore bundles in `src/gencode_gov/evidence/supply_chain.py`) |
| **`pre-commit`** | Local & CI Git hook orchestrator ([pre-commit.com](https://pre-commit.com/)) | No | Hook runner (executes external linters/formatters) | No | No | **Complementary pre-gate** for fast formatting/linting prior to commit-pinned `gencode-gov verify` |

---

## 2. Detailed Architectural Comparison

### 2.1 AGENTS.md & Open Agent Skills (`SKILL.md`)
- **Primary Role**: [AGENTS.md](https://agents.md/) standardizes repository-level guidance for AI coding agents, while [Agent Skills (`SKILL.md`)](https://agentskills.io/specification) defines a portable, progressive-disclosure skill directory format.
- **Scope Boundary**: Neither specification includes a deterministic CLI gate engine, JSON Schema validator, commit-pinned evidence ledger, or independent security audit mechanism.
- **How GENCODE-GOV Relates**: GENCODE-GOV implements both standards natively via [../../AGENTS.md](../../AGENTS.md), 10 `SKILL.md` packs in `skills/`, and the six-tier compatibility model documented in [../../COMPATIBILITY.md](../../COMPATIBILITY.md).

### 2.2 Semgrep Community Edition
- **Primary Role**: [Semgrep CE](https://docs.semgrep.dev/getting-started/quickstart-ce) performs fast, polyglot Abstract Syntax Tree (AST) pattern matching and SAST across 30+ programming languages.
- **Scope Boundary**: Semgrep focuses on static code analysis and SARIF/JSON reporting rather than multi-domain engineering governance (architecture, release readiness, observability, documentation, or AI agent provenance).
- **How GENCODE-GOV Relates**: GENCODE-GOV does not replace dedicated SAST scanners. Under rule `SE-SEC-GOV-001`, GENCODE-GOV delegates SAST authority to TSAR and SARIF-producing scanners while verifying that findings, evidence, and gate verdicts are recorded against the exact commit SHA.

### 2.3 Open Policy Agent (OPA) & Conftest
- **Primary Role**: [OPA](https://openpolicyagent.org/docs) and Conftest evaluate structured JSON/YAML data using Rego policies, excelling at Kubernetes admission control, Terraform plan validation, and microservice API authorization.
- **Scope Boundary**: OPA is a general-purpose policy evaluator rather than an AI agent instruction framework, evidence ledger, or multi-agent separation-of-duties auditor.
- **How GENCODE-GOV Relates**: Teams running OPA/Conftest for infrastructure-as-code or runtime admission control can continue using them alongside GENCODE-GOV in CI/CD pipelines.

### 2.4 OpenSSF Scorecard & SLSA Provenance
- **Primary Role**: [OpenSSF Scorecard](https://scorecard.dev/) assesses repository-level security hygiene (branch protection, pinned dependencies, token permissions), while [SLSA](https://slsa.dev/spec/v1.0/verifying-artifacts) defines verifiable build provenance attestations.
- **Scope Boundary**: Neither tool governs AI-assisted development workflows, enforces 16-domain engineering gates, or records commit-pinned `discovery_provenance` vs. `verifier_id` separation-of-duties audits.
- **How GENCODE-GOV Relates**: Complementary. `src/gencode_gov/evidence/supply_chain.py` re-verifies SLSA provenance and Sigstore bundles as part of GENCODE-GOV's evidence and supply-chain assurance workflow.

### 2.5 `pre-commit`
- **Primary Role**: [`pre-commit`](https://pre-commit.com/) manages multi-language Git hook execution for fast local formatting, linting, and static checks before commits are created.
- **Scope Boundary**: `pre-commit` is an orchestrator for point-in-time hooks and does not maintain a commit-pinned SHA-256 evidence ledger or OS-isolated security audit workflow.
- **How GENCODE-GOV Relates**: Complementary. Teams commonly run `pre-commit` for immediate developer feedback on formatting/linting, followed by commit-pinned `gencode-gov verify` in CI and release gates.

---

## 3. When to Choose Standalone Alternatives vs. Combining with GENCODE-GOV

### Choose Standalone Alternatives When:
- **You only need SAST across many languages**: Semgrep CE or a dedicated SARIF scanner is sufficient if you do not require AI agent governance, multi-domain engineering gates, or commit-pinned evidence ledgers.
- **You only need Kubernetes, Terraform, or runtime API policy enforcement**: OPA / Conftest is purpose-built for Rego-based infrastructure and runtime admission control.
- **You only need repository security posture scoring or build provenance**: OpenSSF Scorecard and SLSA provenance tools address those specific supply-chain requirements without adopting an AI-agent governance framework.
- **You only need lightweight local Git hooks**: `pre-commit` is simpler when all you need is automated formatting and linting before `git commit`.

### Combine with GENCODE-GOV When:
- **AI coding agents contribute to production repositories**: You need portable [../../AGENTS.md](../../AGENTS.md) and `SKILL.md` guidance paired with deterministic, out-of-band `gencode-gov verify` enforcement.
- **You need multi-domain engineering gates beyond SAST**: You want structured rules across all 16 `SE-*` domains validated against 15 Draft 2020-12 JSON Schemas.
- **Auditability requires commit-pinned SHA-256 evidence**: You need `.gencode-gov/evidence/` records tied to exact commit SHAs, including re-verified SLSA/Sigstore supply-chain artifacts.
- **Security review requires separation of duties**: You need OS-isolated verification where `verifier_id != discovery_provenance.agent_id` so the agent generating code cannot self-certify its own security audit.

---

## 4. Related Documentation

- [../../README.md](../../README.md) — Framework overview, CLI usage, and architecture
- [../../COMPATIBILITY.md](../../COMPATIBILITY.md) — Six-tier agent compatibility and evidence maturity model
- [../../ONBOARDING.md](../../ONBOARDING.md) — Enterprise onboarding and CI integration guide
- [../../SECURITY.md](../../SECURITY.md) — Security policy and disclosure process
- [../../AGENTS.md](../../AGENTS.md) — Root repository agent instructions
