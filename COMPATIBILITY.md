# COMPATIBILITY

GENCODE-GOV distinguishes **declaration and file installation** from **runtime verification**. Do not infer that an external AI coding agent discovered, loaded, or obeyed governance instructions merely because files exist on disk.

Canonical contracts are declared in [manifest/compatibility.yaml](manifest/compatibility.yaml) and [manifest/integrations.yaml](manifest/integrations.yaml).

---

## Six-Tier Integration & Evidence Maturity Model

Grounded in [manifest/integrations.yaml](manifest/integrations.yaml) and `src/gencode_gov/core/constants.py` (`VERIFICATION_LEVELS = ("installed", "discoverable", "activated", "configured", "verified")`, preceded by `declared`):

| Tier | Level | What Is Proven | What Is NOT Proven |
| --- | --- | --- | --- |
| **0** | `declared` | Cataloged in `manifest/`, `integrations/`, or docs | Zero host files, binaries, or runtime behavior proven |
| **1** | `installed` | Files or wheel staged on disk with SHA-256 digests in `skills-lock.json` or `gencode-gov version` | Never proves an external AI agent discovered, loaded, or obeyed them |
| **2** | `discoverable` | CLI binary found on `PATH` in `gencode-gov audit runtimes --json` or client lookup path matched | Does not prove session activation, rules compliance, or valid execution |
| **3** | `activated` | Governance `SKILL.md` + `references/` or session prompt loaded into active session context | Does not prove behavioral compliance or clean-commit evidence |
| **4** | `configured` | `.gencode-gov/project.yaml`, `.gencode-gov/config.yaml`, schemas, rules, and local tools pass `gencode-gov doctor` and `gencode-gov validate` | Does not prove out-of-band `PASS` on a specific target `HEAD` commit |
| **5** | `verified` | Out-of-band execution against a clean 40-char Git `HEAD` `commit_sha` producing SHA-256-pinned `EVID-GENCODE-GOV-*.json` `PASS` records and distinct hunter/verifier `session_id`s | Applies strictly **per commit and runtime** — never provider-wide |

---

## Honest Integration Verification Matrix

Reconciling [manifest/integrations.yaml](manifest/integrations.yaml) and [manifest/compatibility.yaml](manifest/compatibility.yaml):

| Integration / Runtime | Mechanism | Current Verification Tier | Evidence & Fail-Closed Behavior |
| --- | --- | --- | --- |
| `python-isolated-worker` | `IsolatedSubprocessWorkerRuntime` (`pid != os.getpid()`) | **`verified` in CI** | Verified on `ubuntu-latest` across Python `3.11`–`3.13` |
| `command` | `ExternalCliAgentRuntime` (`--agent-cmd` / `GENCODE_GOV_AGENT_CMD`) | **`verified` (adapter isolation & protocol in CI)** | Process isolation and JSON/evidence protocol verified; model reasoning depends on the user-supplied command |
| External vendor CLIs (`claude-cli`, `codex-cli`, `gemini-cli`) | Capability probe on `PATH` | **`discoverable` / Fail-Closed (`BLOCKED`, exit `1`)** | Probed on `PATH`; not executed against proprietary cloud APIs in public CI |
| Packaged model & platform scaffolds | [manifest/integrations.yaml](manifest/integrations.yaml): 8 model profiles (Tier 1: `claude`, `openai-o`, `gpt`, `gemini`, `kimi`; Tier 2: `deepseek-coder`, `code-llama`, `qwen-coder`) + `github-copilot` (capped at `max_verification_level: configured`) + `generic-agents` (`manual`) | **`declared` / `configured` scaffolds** | Zero provider-wide behavioral compliance is claimed |
| Open `Agent Skills` & `AGENTS.md` | `skills/gencode-gov/` + 9 domain skills via `npx skills` (Node.js `>=22.20`) and [AGENTS.md](AGENTS.md) | **`installed` & Parity-Validated** | Staged and parity-checked against `src/gencode_gov/resources/agent_pack/` |
| Delegated security gate & supply-chain verifiers | `TSAR >= 1.1.0`, `syft`, `slsa-verifier`, `cosign` | **`verified` (SBOM E2E) / `configured` (SLSA workflow; published release at SLSA Build L0)** | `tsar-e2e.yml` verifies real pinned `TSAR` CLI integration and `supply-chain-e2e.yml` verifies `syft` CycloneDX SBOM commit-binding per PR; `slsa-release.yml` configures SLSA Build L3-capable provenance (`generator_generic_slsa3.yml@v2.1.0`), while published `v0.1.0` assets remain `Build L0` until the authorized `v1.0.0` tag release publishes `multiple.intoto.jsonl`; missing local binaries resolve fail-closed to `BLOCKED` |

---

## OS Compatibility Matrix

| Operating System | Python Support | CI Verification Scope | Sandbox & Fail-Closed Behavior |
| --- | --- | --- | --- |
| **Linux (`ubuntu-latest`)** | `3.11`–`3.13` | **Fully supported** across all 20 workflows | Full POSIX `O_NOFOLLOW`, `dir_fd`, `resource` rlimits, and Linux network-namespace isolation (`bwrap` / `unshare -r --net`); if namespace creation is denied, `SandboxExecutor` fails closed to `BLOCKED`; standalone wheel & sdist verified outside checkout without GENCODE_GOV_ROOT |
| **macOS** | `3.11`–`3.13` | Verified in `installation-test.yml` (core CLI + all 11 `audit` subcommands) | Core CLI, Agent Skills, and deterministic `audit` subcommands supported with POSIX `O_NOFOLLOW`, `dir_fd`, and `resource` `rlimits` (`rlimit-only`) only — **no** Linux kernel namespace isolation; network-isolated `SandboxExecutor` checks and `--sandbox-mode required` fail closed to `BLOCKED` |
| **Windows** | `3.11`–`3.13` | Verified in `installation-test.yml` (core CLI + all 11 `audit` subcommands) | Core CLI, Agent Skills, and deterministic `audit` subcommands supported without POSIX `rlimits` or Linux kernel isolation; **all** `SandboxExecutor` bounded process checks and `--sandbox-mode required` fail closed to `BLOCKED` |

Multi-agent independent session mode (`--execution-mode multi_agent_independent_sessions`) requires at least two completed OS-isolated sessions (`pid != os.getpid()`) with distinct discovery and verification `session_id`s.

---

## Core API & Artifact Contracts

Canonical entrypoints, frozen APIs (`4`), schemas (`15`), report formats (`4`: `json`, `markdown`, `html`, `sarif`), and CycloneDX SBOM formats (`2`: `json`, `xml`) are declared in [manifest/compatibility.yaml](manifest/compatibility.yaml):

| Surface | Canonical Identifier / Path | Notes |
| --- | --- | --- |
| Python package (`4` `frozen_apis`) | `src/gencode_gov/` (`import gencode_gov`) | Frozen entrypoints: `src/gencode_gov/cli.py::main`, `src/gencode_gov/config.py::load_manifest`, `src/gencode_gov/evidence/store.py::read_evidence`, `src/gencode_gov/assessment/gates.py::evaluate` |
| CLI command | `gencode-gov` | Installed via `pyproject.toml` `[project.scripts]` |
| Workspace directory | `.gencode-gov/` | Contains `project.yaml`, `config.yaml`, `evidence/`, `reports/`, `state/`, and `agent-pack/` |
| Primary Agent Skill | `skills/gencode-gov/` (`name: gencode-gov`) | Includes `SKILL.md` and self-contained `references/` for `npx skills add` |
| Base exception | `GencodeGovError` (`GENCODE_GOV_ERROR`) | Defined in `src/gencode_gov/core/errors.py` |
| Schemas & Reports | `schemas/` (`15` schemas) | `4` report formats (`json`, `markdown`, `html`, `sarif`); `2` CycloneDX SBOM formats (`json`, `xml`) |
| Evidence & SBOM keys | `source: "gencode-gov"`, `EVID-GENCODE-GOV-*`, `gencode-gov:commit-sha`, `gencode-gov:generator` | Validated by `schemas/evidence.schema.json` and `supply_chain.py` |
| Environment variables | `GENCODE_GOV_ROOT`, `GENCODE_GOV_AGENT_CMD`, `GENCODE_GOV_AGENT_SESSION_ID`, `GENCODE_GOV_TASK_FILE`, `GENCODE_GOV_SANDBOX` | Validated fail-closed in `config.py`, `runtime.py`, and `sandbox.py` |

See also: [SECURITY_AGENTS.md](SECURITY_AGENTS.md) and [ONBOARDING.md](ONBOARDING.md).
