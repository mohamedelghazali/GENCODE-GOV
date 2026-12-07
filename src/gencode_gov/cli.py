"""GENCODE-GOV command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

from gencode_gov import __version__


def _repo_root() -> Path:
   _env = os.environ.get("GENCODE_GOV_ROOT")
   if _env:
       return Path(_env).resolve()
   pkg_dir = Path(__file__).resolve().parent
   checkout = pkg_dir.parents[1]
   if (checkout / "manifest" / "index.yaml").is_file():
       return checkout
   bundled = pkg_dir / "resources" / "catalog"
   return bundled if (bundled / "manifest" / "index.yaml").is_file() else checkout


def _project_template_root() -> Path:
    """Locate project schemas and profiles in a checkout or installed wheel."""
    repository_root = _repo_root()
    if (repository_root / "schemas" / "project.schema.json").is_file() and (
        repository_root / "projects"
    ).is_dir():
        return repository_root
    return Path(__file__).resolve().parent / "resources" / "project_templates"


def cmd_version(args: argparse.Namespace) -> int:
    if getattr(args, "json", False):
        payload = {
            "name": "GENCODE-GOV",
            "identifier": "gencode-gov",
            "package": "gencode_gov",
            "version": __version__,
        }
        print(json.dumps(payload, indent=2))
    else:
        print(f"GENCODE-GOV {__version__}")
    return 0


def cmd_doctor(_args: argparse.Namespace) -> int:
    failures: list[str] = []
    warnings: list[str] = []
    root = _repo_root()
    for required in ("VERSION", "manifest/index.yaml", "README.md", "AGENTS.md"):
        if not (root / required).exists():
            failures.append(f"missing required file: {required}")
    try:
        from gencode_gov.config import load_manifest

        _ = load_manifest(root).version
    except Exception as exc:
        failures.append(f"manifest load failed: {exc}")
    try:
        from gencode_gov.integrations.tsar.adapter import TsarAdapter

        if not TsarAdapter().health_check():
            warnings.append(
                "TSAR is not available; security verification remains BLOCKED until configured"
            )
    except Exception as exc:
        warnings.append(f"optional TSAR integration check failed: {exc}")
    if failures:
        print("GENCODE-GOV doctor — FAILED")
        for failure in failures:
            print(f"  [FAIL] {failure}")
        for warning in warnings:
            print(f"  [WARN] {warning}")
        return 1
    print("GENCODE-GOV doctor — OK")
    print(f"  Python:  {sys.version.split()[0]}")
    print(f"  Version: {__version__}")
    print(f"  Root:    {root}")
    for warning in warnings:
        print(f"  [WARN] {warning}")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    from gencode_gov.validation import run_cli_validate

    as_json = bool(getattr(args, "json", False))
    explicit_root = getattr(args, "root", None)
    if explicit_root:
        return run_cli_validate(Path(explicit_root).resolve(), as_json=as_json)
    repo = _repo_root()
    if not (repo / "scripts" / "validation" / "validate_all.py").is_file():
        return run_cli_validate(
            Path.cwd().resolve() if (Path.cwd() / "rules").is_dir() else repo,
            as_json=as_json,
        )
    if str(repo) not in sys.path:
        sys.path.insert(0, str(repo))
    try:
        from scripts.validation.validate_all import main as validate_main
    except ImportError:
        print("[FAIL] validation scripts are not available", file=sys.stderr)
        return 1
    if as_json:
        return run_cli_validate(repo, as_json=True)
    return validate_main()


def cmd_inspect(args: argparse.Namespace) -> int:
    from gencode_gov.config import get_manifest
    from gencode_gov.language_support.detector import detect_languages
    from gencode_gov.projects.matcher import match_profile

    project = Path(args.project).resolve()
    if not project.is_dir():
        print(f"[FAIL] not a directory: {project}", file=sys.stderr)
        return 1

    manifest = get_manifest()
    languages = detect_languages(project)
    profile = match_profile(project)
    detected_ids = [lang.definition.id for lang in languages.detected]
    report: dict[str, Any] = {
        "project": str(project),
        "profile": {
            "name": profile.profile,
            "reason": profile.reason,
            "explicit": profile.explicit,
        },
        "languages": {
            "detected": detected_ids,
            "unknown": languages.unknown,
        },
        "system": {
            "name": manifest.name,
            "version": manifest.version,
        },
    }

    if getattr(args, "tools", False):
        from gencode_gov.cli_extensions import build_tools_matrix

        report["tools"] = build_tools_matrix(project, _repo_root())

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Project: {project}")
        print(f"Profile: {profile.profile} ({profile.reason})")
        print("Languages detected:")
        for lang_id in detected_ids:
            print(f"  - {lang_id}")
        if languages.unknown:
            print("Unknown language files:")
            for ext in languages.unknown:
                print(f"  - {ext}")
    return 0


def _commit_sha(project: Path) -> str | None:
    git_executable = shutil.which("git")
    if git_executable is None:
        print("[FAIL] git executable not found on PATH", file=sys.stderr)
        return None
    try:
        # The executable and argument vector are fixed; shell execution is disabled.
        result = subprocess.run(  # noqa: S603 - resolved git executable and fixed arguments
            [git_executable, "rev-parse", "HEAD"],
            cwd=project,
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        commit_sha = result.stdout.strip()
        return commit_sha if re.fullmatch(r"[0-9a-f]{40}", commit_sha) else None
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"[FAIL] cannot resolve commit SHA: {exc}", file=sys.stderr)
        return None


def _working_tree_clean(project: Path) -> bool:
    git_executable = shutil.which("git")
    if git_executable is None:
        return False
    try:
        result = subprocess.run(  # noqa: S603
            [git_executable, "status", "--porcelain", "--untracked-files=all"],
            cwd=project,
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    runtime_prefixes = (".gencode-gov/reports/", ".gencode-gov/evidence/", ".gencode-gov/state/")
    for raw_line in result.stdout.splitlines():
        if not raw_line.strip():
            continue
        rel = raw_line[3:].strip().strip('"')
        if " -> " in rel:
            rel = rel.split(" -> ", 1)[1].strip().strip('"')
        if any(rel == p.rstrip("/") or rel.startswith(p) for p in runtime_prefixes):
            continue
        return False
    return True


def cmd_audit(args: argparse.Namespace) -> int:
    from gencode_gov.security_audit.cli_dispatch import (
        SECURITY_AUDIT_ACTIONS,
        dispatch_security_audit,
    )

    first_arg = getattr(args, "project", ".")
    if isinstance(first_arg, str) and first_arg in SECURITY_AUDIT_ACTIONS:
        return dispatch_security_audit(first_arg, args, commit_resolver=_commit_sha)

    if getattr(args, "project_flag", None):
        args.project = args.project_flag

    from gencode_gov.rules.loader import load_rules_dir

    rules_result = load_rules_dir(_repo_root() / "rules")
    if not rules_result.ok:
        print(f"[FAIL] rule load errors: {len(rules_result.errors)}", file=sys.stderr)
        for error in rules_result.errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    # Keep audit and verify on the same runner map so a domain can never be
    # reported as PASS by an unrelated verification tool.
    return cmd_verify(args)


def cmd_assess(args: argparse.Namespace) -> int:
    import contextlib
    import io

    from gencode_gov.reporting.html_reporter import _atomic_safe_write

    as_json = bool(getattr(args, "json", False))
    project = Path(args.project).resolve()
    if as_json:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = _orig_cmd_assess(args)
    else:
        rc = _orig_cmd_assess(args)
    assess_root = project / ".gencode-gov" / "reports" / "assessments"
    rule_summaries: list[dict[str, Any]] = []
    if assess_root.is_dir():
        run_dirs = sorted(
            (d for d in assess_root.iterdir() if d.is_dir()),
            key=lambda d: d.stat().st_mtime_ns,
        )
        if run_dirs:
            for rf in sorted(run_dirs[-1].glob("*.json")):
                try:
                    item = json.loads(rf.read_text(encoding="utf-8"))
                    if isinstance(item, dict):
                        rsns = item.get("reasons", [])
                        item.setdefault("reason", "; ".join(str(x) for x in rsns))
                        rule_summaries.append(item)
                except (OSError, json.JSONDecodeError) as _err:  # pragma: no cover
                    _ = _err
    if rule_summaries:
        recorded_sha = str(rule_summaries[0].get("commit_sha") or "uncommitted")
        payload = {
            "project": project.name,
            "commit_sha": recorded_sha,
            "decision": "APPROVED" if rc == 0 else "BLOCKED",
            "exit_code": rc,
            "score": {"total": 100.0 if rc == 0 else 0.0},
            "rules": rule_summaries,
        }
        try:
            _atomic_safe_write(
                project / ".gencode-gov" / "reports" / "latest-assessment.json",
                json.dumps(payload, indent=2) + "\n",
                root_anchor=project,
            )
        except OSError as _err:  # pragma: no cover
            _ = _err
        if as_json:
            print(json.dumps(payload, indent=2))
    elif as_json:
        print(
            json.dumps(
                {"project": project.name, "decision": "BLOCKED", "exit_code": rc, "rules": []},
                indent=2,
            )
        )
    return rc


def _orig_cmd_assess(args: argparse.Namespace) -> int:
    """Execute supported methods; require a clean, commit-bound project snapshot."""
    from gencode_gov.assessment.decision import decide
    from gencode_gov.assessment.gates import RuleOutcome, evaluate_all_gates
    from gencode_gov.assessment.scorer import score_from_outcomes
    from gencode_gov.core.constants import (
        ALL_ENFORCEMENT,
        STATUS_BLOCKED,
        STATUS_FAIL,
        STATUS_NOT_APPLICABLE,
        STATUS_PASS,
    )
    from gencode_gov.core.errors import ConfigError, EvidenceError, GateError
    from gencode_gov.evidence.collector import EvidenceCollector
    from gencode_gov.evidence.store import EvidenceStore
    from gencode_gov.projects.loader import list_profiles
    from gencode_gov.projects.matcher import match_profile
    from gencode_gov.rules.loader import load_rules_dir
    from gencode_gov.verification.methods import resolve_methods
    from gencode_gov.verification.runners.base import RunnerOutcome, RunnerResult
    from gencode_gov.verification.runners.mypy_runner import MypyRunner
    from gencode_gov.verification.runners.tsar_runner import TsarRunner

    project = Path(args.project).resolve()
    if not project.is_dir():
        print(f"[FAIL] not a directory: {project}", file=sys.stderr)
        return 1

    rules_result = load_rules_dir(_repo_root() / "rules")
    if not rules_result.ok:
        print(f"[FAIL] rule load errors: {len(rules_result.errors)}", file=sys.stderr)
        for error in rules_result.errors:
            print(f"  - {error}", file=sys.stderr)
        return 1

    try:
        records = list(EvidenceStore(project).iter_records())
        profile = match_profile(project)
        available_profiles = set(list_profiles(_project_template_root()))
        if profile.profile not in available_profiles:
            raise ConfigError(f"unknown project profile: {profile.profile!r}")
    except EvidenceError as exc:
        print(f"[FAIL] evidence integrity check failed: {exc}", file=sys.stderr)
        return 1
    except (ConfigError, OSError, ValueError) as exc:
        print(f"[FAIL] project applicability could not be determined: {exc}", file=sys.stderr)
        return 1

    commit_sha = _commit_sha(project)
    working_tree_clean = commit_sha is not None and _working_tree_clean(project)
    active_rules = [rule for rule in rules_result.rules if rule.status == "active"]
    assessment_id = f"ASSESS-{uuid.uuid4().hex[:12].upper()}"
    evidence_records_written = 0
    planned: dict[str, tuple[tuple[tuple[str, Any], ...], bool, str | None]] = {}
    required_runners: set[str] = set()
    total_methods = implemented_methods = human_review_rules = malformed_rules = 0

    print(f"Project profile: {profile.profile} ({profile.reason})")
    print("Rule verification execution:")
    for rule in active_rules:
        if not re.fullmatch(r"SE-[A-Z]+(-[A-Z]+)?-\d{3,}", rule.id):
            malformed_rules += 1
            planned[rule.id] = ((), False, "rule identifier does not match the evidence schema")
            print(f"  {rule.id}: BLOCKED (invalid rule identifier)")
            continue
        scope = rule.raw.get("scope", {"project_types": ["all"]})
        project_types = scope.get("project_types") if isinstance(scope, dict) else None
        if (
            not isinstance(project_types, list)
            or not project_types
            or any(not isinstance(item, str) or not item for item in project_types)
        ):
            malformed_rules += 1
            planned[rule.id] = ((), False, "scope.project_types is missing or malformed")
            print(f"  {rule.id}: BLOCKED (invalid project scope)")
            continue

        if (
            commit_sha is not None
            and working_tree_clean
            and profile.explicit
            and profile.profile != "universal"
            and "all" not in project_types
            and profile.profile not in project_types
        ):
            planned[rule.id] = ((), False, None)
            print(f"  {rule.id}: NOT_APPLICABLE (outside declared project scope)")
            continue

        verification = rule.raw.get("verification")
        methods = verification.get("methods") if isinstance(verification, dict) else None
        try:
            resolutions = resolve_methods(methods)
        except ValueError as exc:
            malformed_rules += 1
            planned[rule.id] = ((), False, str(exc))
            print(f"  {rule.id}: BLOCKED ({exc})")
            continue

        total_methods += len(resolutions)
        supported = [
            (method, implementation)
            for method, implementation in resolutions
            if implementation is not None and rule.domain in implementation.allowed_domains
        ]
        implemented_methods += len(supported)
        required_runners.update(implementation.runner for _, implementation in supported)

        human_review = rule.raw.get("human_review", {})
        if not isinstance(human_review, dict) or not isinstance(
            human_review.get("required", False), bool
        ):
            malformed_rules += 1
            planned[rule.id] = (resolutions, False, "human_review declaration is malformed")
            print(f"  {rule.id}: BLOCKED (human_review declaration is malformed)")
            continue
        review_required = human_review.get("required", False)
        human_review_rules += int(review_required)
        planned[rule.id] = (resolutions, review_required, None)
        print(
            f"  {rule.id}: {len(supported)}/{len(resolutions)} methods implemented; "
            f"human review {'required' if review_required else 'not required'}"
        )

    runner_instances = {
        "mypy": MypyRunner(),
        "tsar": TsarRunner(),
    }
    runner_results: dict[str, RunnerResult] = {}

    if commit_sha is None:
        block_reason = "assessment requires a resolvable Git commit SHA"
    elif not working_tree_clean:
        block_reason = "working tree is dirty or its clean state could not be verified"
    else:
        block_reason = ""
    if block_reason:
        for runner_name in required_runners:
            runner_results[runner_name] = RunnerResult(
                runner=runner_name,
                outcome=RunnerOutcome.BLOCKED,
                reason=block_reason,
            )
    else:
        from gencode_gov.verification.assess_dispatch import create_assess_runner

        for runner_name in sorted(required_runners):
            runner = runner_instances.get(runner_name) or create_assess_runner(runner_name)
            if runner is None:
                runner_results[runner_name] = RunnerResult(
                    runner=runner_name,
                    outcome=RunnerOutcome.BLOCKED,
                    reason="registered runner has no executable implementation",
                )
                continue
            try:
                result = runner.run(project)
            except Exception as exc:
                result = RunnerResult(
                    runner=runner_name,
                    outcome=RunnerOutcome.BLOCKED,
                    reason=f"runner crashed: {type(exc).__name__}: {exc}",
                )
            if not isinstance(result, RunnerResult) or not isinstance(
                result.outcome, RunnerOutcome
            ):
                result = RunnerResult(
                    runner=runner_name,
                    outcome=RunnerOutcome.BLOCKED,
                    reason="runner returned an invalid result",
                )
            elif result.outcome != RunnerOutcome.BLOCKED:
                artifact_error = ""
                if not result.artifacts:
                    artifact_error = "runner returned a verdict without evidence artifacts"
                else:
                    for artifact in result.artifacts:
                        try:
                            resolved = Path(artifact).resolve()
                            resolved.relative_to(project)
                            if not resolved.is_file():
                                artifact_error = f"runner artifact is missing: {artifact}"
                                break
                        except (OSError, RuntimeError, TypeError, ValueError):
                            artifact_error = f"runner artifact is outside project root: {artifact}"
                            break
                if artifact_error:
                    result = RunnerResult(
                        runner=runner_name,
                        outcome=RunnerOutcome.BLOCKED,
                        reason=artifact_error,
                    )
            runner_results[runner_name] = result

        current_commit_sha = _commit_sha(project)
        current_working_tree_clean = _working_tree_clean(project)
        if current_commit_sha != commit_sha or not current_working_tree_clean:
            working_tree_clean = False
            for runner_name in required_runners:
                runner_results[runner_name] = RunnerResult(
                    runner=runner_name,
                    outcome=RunnerOutcome.BLOCKED,
                    reason="project commit or working tree changed "
                    "during assessment; rerun required",
                )

    def method_status(method_id: str, runner_name: str, current_rule: Any) -> tuple[str, str]:
        result = runner_results.get(runner_name)
        if result is None or result.outcome == RunnerOutcome.BLOCKED:
            return STATUS_BLOCKED, (
                result.reason if result is not None else "verification method was not executed"
            )
        if method_id == "type-checker-execution":
            if result.outcome in {RunnerOutcome.PASS, RunnerOutcome.FAIL}:
                return STATUS_PASS, "Mypy executed and produced an evidence artifact"
        elif method_id == "zero-type-errors-check":
            if result.outcome == RunnerOutcome.PASS:
                return STATUS_PASS, "Mypy reported zero type errors"
            return STATUS_FAIL, result.reason or "Mypy reported type errors"
        elif method_id == "tsar-audit-invocation":
            if result.outcome == RunnerOutcome.PASS:
                return STATUS_PASS, "TSAR audit and acceptance checks passed"
            return STATUS_FAIL, result.reason or "TSAR reported unresolved security findings"
        elif method_id in {
            "evidence-integrity-check",
            "evidence-commit-match",
            "evidence-freshness-check",
            "timestamp-verification",
        } and result.outcome in {RunnerOutcome.PASS, RunnerOutcome.FAIL}:
            return STATUS_PASS, "TSAR evidence integrity, provenance, and freshness verified"
        from gencode_gov.verification.assess_dispatch import evaluate_extended_method

        extended = evaluate_extended_method(
            method_id, result, project, rule=current_rule, commit_sha=commit_sha
        )
        if extended is not None:
            return extended
        return STATUS_BLOCKED, result.reason or "method did not establish its acceptance criteria"

    outcomes_per_domain: dict[str, list[RuleOutcome]] = {}
    complete = commit_sha is not None and working_tree_clean
    print("Rule outcomes:")
    for rule in active_rules:
        resolutions, review_required, planning_error = planned[rule.id]
        if planning_error is not None:
            rule_status = STATUS_BLOCKED
            reasons = [planning_error]
            method_details: list[tuple[str, str, str]] = []
        elif not resolutions and not review_required:
            rule_status = STATUS_NOT_APPLICABLE
            reasons = ["outside declared project scope"]
            method_details = []
        else:
            method_details = []
            for method_id, implementation in resolutions:
                if implementation is None:
                    status = STATUS_BLOCKED
                    reason = (
                        "authorized human approval evidence is not available"
                        if method_id == "human-review"
                        else "no executable implementation is registered"
                    )
                elif rule.domain not in implementation.allowed_domains:
                    status = STATUS_BLOCKED
                    reason = f"implementation is not approved for rule domain {rule.domain!r}"
                else:
                    status, reason = method_status(method_id, implementation.runner, rule)
                method_details.append((method_id, status, reason))

            if review_required and not any(
                item[0] in {"human-review", "human-security-review", "human-approval"}
                for item in method_details
            ):
                from gencode_gov.evidence.attestation import verify_human_attestation

                _hr_cfg = rule.raw.get("human_review", {}) if isinstance(rule.raw, dict) else {}
                _hr_role = _hr_cfg.get("approver_role") if isinstance(_hr_cfg, dict) else None
                _h_st, _h_rsn = verify_human_attestation(
                    project,
                    rule_id=rule.id,
                    expected_commit_sha=commit_sha,
                    required_role=(
                        str(_hr_role) if isinstance(_hr_role, str) and _hr_role.strip() else None
                    ),
                )
                method_details.append(("human-review-approval", _h_st, _h_rsn))

            statuses = [item[1] for item in method_details]
            if STATUS_FAIL in statuses:
                rule_status = STATUS_FAIL
            elif STATUS_BLOCKED in statuses or not statuses:
                rule_status = STATUS_BLOCKED
            else:
                rule_status = STATUS_PASS
            reasons = [
                f"{method_id}: {reason}"
                for method_id, status, reason in method_details
                if status != STATUS_PASS
            ]

        if rule.enforcement not in ALL_ENFORCEMENT:
            rule_status = STATUS_BLOCKED
            reasons.append(f"unsupported enforcement level: {rule.enforcement!r}")
            malformed_rules += 1

        if commit_sha is not None and re.fullmatch(r"SE-[A-Z]+(-[A-Z]+)?-\d{3,}", rule.id):
            try:
                summary_dir = project / ".gencode-gov" / "reports" / "assessments" / assessment_id
                summary_dir.mkdir(parents=True, exist_ok=True)
                resolved_summary_dir = summary_dir.resolve()
                resolved_summary_dir.relative_to(project)
                summary_path = resolved_summary_dir / f"{rule.id}.json"
                if summary_path.is_symlink():
                    raise EvidenceError("refusing symlinked assessment summary")
                artifact_paths: set[Path] = set()
                for _, implementation in resolutions:
                    if implementation is None or rule.domain not in implementation.allowed_domains:
                        continue
                    runner_result = runner_results.get(implementation.runner)
                    if runner_result is not None and runner_result.outcome in {
                        RunnerOutcome.PASS,
                        RunnerOutcome.FAIL,
                    }:
                        artifact_paths.update(
                            Path(item).resolve() for item in runner_result.artifacts
                        )
                summary = {
                    "assessment_id": assessment_id,
                    "rule_id": rule.id,
                    "domain": rule.domain,
                    "enforcement": rule.enforcement,
                    "status": rule_status,
                    "commit_sha": commit_sha,
                    "project_profile": profile.profile,
                    "working_tree_clean": working_tree_clean,
                    "human_review_required": review_required,
                    "methods": [
                        {"method_id": method_id, "status": status, "reason": reason}
                        for method_id, status, reason in method_details
                    ],
                    "artifacts": [
                        path.relative_to(project).as_posix() for path in sorted(artifact_paths)
                    ],
                    "reasons": reasons,
                }
                with summary_path.open("x", encoding="utf-8") as stream:
                    json.dump(summary, stream, indent=2, sort_keys=True)
                    stream.write("\n")
                collector = EvidenceCollector(root=project)
                draft = collector.new_evidence(
                    source="gencode-gov",
                    source_version=__version__,
                    commit_sha=commit_sha,
                    status=rule_status,
                )
                draft.rule_ids = [rule.id]
                draft.notes = (
                    f"Rule-level assessment {assessment_id}; generated by live verification"
                )
                for artifact_path in sorted(artifact_paths):
                    draft.add_artifact(artifact_path)
                draft.add_artifact(summary_path)
                evidence = draft.to_evidence()
                evidence_store = EvidenceStore(project)
                evidence_store.write(rule.domain, evidence)
                evidence_store.read(rule.domain, str(evidence["evidence_id"]))
                evidence_records_written += 1
            except (EvidenceError, OSError, RuntimeError, ValueError) as exc:
                rule_status = STATUS_BLOCKED
                reasons.append(f"rule assessment evidence could not be persisted: {exc}")
                complete = False

        outcome = RuleOutcome(
            rule_id=rule.id,
            enforcement=rule.enforcement,
            status=rule_status,
            reason="; ".join(reasons),
        )
        outcomes_per_domain.setdefault(rule.domain, []).append(outcome)
        complete = complete and rule_status in {STATUS_PASS, STATUS_NOT_APPLICABLE}
        print(f"  {rule.id}: {rule_status}")
        for method_id, status, reason in method_details:
            print(f"    [{status}] {method_id}: {reason}")

    try:
        verdicts = evaluate_all_gates(outcomes_per_domain)
    except GateError as exc:
        print(f"[FAIL] rule outcomes cannot be evaluated safely: {exc}", file=sys.stderr)
        return 1
    print(f"Active rules inspected: {len(active_rules)}")
    print(
        f"Method implementations present: {implemented_methods}/{total_methods}; "
        f"rules requiring human review: {human_review_rules}; "
        f"malformed rule declarations: {malformed_rules}"
    )
    print(f"Evidence records inspected: {len(records)} (integrity-checked)")
    print(f"New rule-level evidence records persisted: {evidence_records_written}")
    print(f"Commit assessed: {commit_sha or 'UNRESOLVED'}")
    print(f"Working tree clean: {'yes' if working_tree_clean else 'no'}")
    print("Gates:")
    for gate, verdict in verdicts.items():
        print(f"  {gate}: {verdict.status}")

    if not complete or any(verdict.status != STATUS_PASS for verdict in verdicts.values()):
        print("[BLOCKED] one or more rules lack complete, commit-bound verification")
        print("[BLOCKED] no score or readiness level has been computed")
        return 1

    score_domain_map = {
        "requirements": "requirements",
        "architecture": "architecture_and_code_quality",
        "code-quality": "architecture_and_code_quality",
        "testing": "testing",
        "software-security": "security",
        "privacy-compliance": "security",
        "performance": "performance",
        "reliability": "reliability",
        "scalability": "scalability",
        "api-integration": "documentation_deployment_maintenance",
        "database": "documentation_deployment_maintenance",
        "devops": "documentation_deployment_maintenance",
        "infrastructure": "documentation_deployment_maintenance",
        "maintenance": "documentation_deployment_maintenance",
        "observability": "documentation_deployment_maintenance",
        "release": "documentation_deployment_maintenance",
    }
    score_outcomes: dict[str, list[str]] = {}
    for domain, rule_outcomes in outcomes_per_domain.items():
        score_domain = score_domain_map.get(domain)
        if score_domain is not None:
            score_outcomes.setdefault(score_domain, []).extend(
                item.status for item in rule_outcomes
            )
    score = score_from_outcomes(score_outcomes)
    decision = decide(score, verdicts)
    print(f"Engineering score: {score.total:.2f}/{score.maximum:.0f}")
    print(f"Readiness level: {score.level}")
    print(f"Decision: {decision.decision} — {decision.reason}")
    return 0 if decision.decision in {"APPROVED", "APPROVED_WITH_CONDITIONS"} else 1


def cmd_status(args: argparse.Namespace) -> int:
    """Summarize project configuration and persisted verification evidence."""
    from gencode_gov.core.errors import ConfigError, EvidenceError
    from gencode_gov.evidence.store import EvidenceStore
    from gencode_gov.language_support.detector import detect_languages
    from gencode_gov.projects.matcher import match_profile

    project = Path(args.project).resolve()
    if not project.is_dir():
        print(f"[FAIL] not a directory: {project}", file=sys.stderr)
        return 1
    try:
        records = list(EvidenceStore(project).iter_records())
        profile = match_profile(project)
        languages = detect_languages(project)
    except EvidenceError as exc:
        print(f"[FAIL] evidence integrity check failed: {exc}", file=sys.stderr)
        return 1
    except (ConfigError, OSError, ValueError) as exc:
        print(f"[FAIL] project status could not be computed: {exc}", file=sys.stderr)
        return 1

    by_domain: dict[str, dict[str, int]] = {}
    totals = {"PASS": 0, "FAIL": 0, "BLOCKED": 0, "other": 0}
    for record in records:
        domain = record.path.parent.name
        status = record.status.upper()
        bucket = by_domain.setdefault(domain, {"PASS": 0, "FAIL": 0, "BLOCKED": 0, "other": 0})
        key = status if status in {"PASS", "FAIL", "BLOCKED"} else "other"
        bucket[key] += 1
        totals[key] += 1

    detected_language_ids = [item.definition.id for item in languages.detected]
    report = {
        "project": str(project),
        "profile": {
            "name": profile.profile,
            "reason": profile.reason,
            "explicit": profile.explicit,
        },
        "languages": {
            "detected": detected_language_ids,
            "unknown": languages.unknown,
        },
        "evidence": {
            "total": len(records),
            "counts": totals,
            "by_domain": by_domain,
        },
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Project: {project}")
        print(f"Profile: {profile.profile} ({profile.reason})")
        print("Languages: " + (", ".join(detected_language_ids) or "none"))
        print(f"Evidence records: {len(records)}")
        for key, value in totals.items():
            print(f"  {key}: {value}")
        if not records:
            print("  [INFO] no evidence has been recorded yet")
    return 0


def cmd_exceptions_list(args: argparse.Namespace) -> int:
    """List policy exceptions without granting, extending, or revoking them."""
    import yaml

    from gencode_gov.policies.exceptions import load_exceptions

    registry_path = (
        Path(args.registry).expanduser().resolve()
        if args.registry
        else _repo_root() / "system" / "policies" / "exceptions" / "registry.yaml"
    )
    try:
        registry = load_exceptions(registry_path)
    except (OSError, yaml.YAMLError, TypeError, AttributeError, ValueError) as exc:
        print(f"[FAIL] cannot load exception registry: {exc}", file=sys.stderr)
        return 1

    items = []
    for exception in sorted(registry.exceptions, key=lambda item: item.exception_id):
        state = "expired" if exception.is_expired() else exception.status
        items.append(
            {
                "exception_id": exception.exception_id,
                "rule_id": exception.rule_id,
                "owner": exception.owner,
                "approver": exception.approver,
                "expires_at": exception.expires_at,
                "status": state,
                "active": exception.is_active(),
            }
        )
    if args.json:
        print(json.dumps({"registry": str(registry_path), "exceptions": items}, indent=2))
    elif not items:
        print(f"No exceptions registered in {registry_path}")
    else:
        print(f"Exception registry: {registry_path}")
        for item in items:
            marker = "ACTIVE" if item["active"] else str(item["status"]).upper()
            print(
                f"{item['exception_id']} | {item['rule_id']} | {marker} | "
                f"expires {item['expires_at']} | owner {item['owner']}"
            )
    return 0


def _agent_pack_source() -> Path:
    return Path(__file__).resolve().parent / "resources" / "agent_pack"


def cmd_install(args: argparse.Namespace) -> int:
    """Stage the general governance pack without changing agent-specific settings."""
    scope = args.scope
    if scope == "project":
        base = Path(args.project).expanduser().resolve()
        if not base.is_dir():
            print(f"[FAIL] not a directory: {base}", file=sys.stderr)
            return 1
    else:
        base = Path.home().resolve()

    parent = base / ".gencode-gov"
    if parent.is_symlink():
        print(f"[FAIL] refusing symlinked install directory: {parent}", file=sys.stderr)
        return 1

    staging: Path | None = None
    backup: Path | None = None
    try:
        parent.mkdir(parents=True, exist_ok=True)
        resolved_parent = parent.resolve()
        resolved_parent.relative_to(base)
        target = resolved_parent / "agent-pack"
        if target.is_symlink():
            raise ValueError(f"refusing symlinked agent pack: {target}")
        if target.exists() and not args.force:
            print(
                f"[FAIL] agent pack already exists: {target} (use --force)",
                file=sys.stderr,
            )
            return 1

        source = _agent_pack_source()
        if not source.is_dir():
            raise OSError(f"packaged agent resources not found: {source}")
        files = sorted(
            item.relative_to(source).as_posix() for item in source.rglob("*") if item.is_file()
        )
        if not files:
            raise OSError(f"agent resource pack is empty: {source}")

        staging = Path(tempfile.mkdtemp(prefix=".agent-pack-staging-", dir=resolved_parent))
        shutil.copytree(source, staging, dirs_exist_ok=True)
        manifest = {
            "format_version": 1,
            "gencode_gov_version": __version__,
            "scope": scope,
            "activation": "manual",
            "files": files,
        }
        (staging / "manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

        if target.exists():
            backup = Path(tempfile.mkdtemp(prefix=".agent-pack-backup-", dir=resolved_parent))
            backup.rmdir()
            target.rename(backup)
        try:
            staging.rename(target)
            staging = None
        except OSError:
            if backup is not None and backup.exists() and not target.exists():
                backup.rename(target)
                backup = None
            raise
        if backup is not None:
            shutil.rmtree(backup, ignore_errors=True)
            backup = None
    except (OSError, ValueError) as exc:
        print(f"[FAIL] agent pack installation failed: {exc}", file=sys.stderr)
        return 1
    finally:
        if staging is not None and staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        if backup is not None and backup.exists():
            if not target.exists():
                backup.rename(target)
            else:
                shutil.rmtree(backup, ignore_errors=True)

    print(f"[OK] governance pack staged: {target}")
    print("  Agent-specific settings were not changed; activation must be verified per product.")
    return 0


def cmd_project_init(args: argparse.Namespace) -> int:
    """Create a schema-validated project declaration without overwriting by default."""
    import jsonschema
    import yaml

    from gencode_gov.language_support.detector import detect_languages
    from gencode_gov.projects.loader import list_profiles

    project = Path(args.project).expanduser().resolve()
    if not project.is_dir():
        print(f"[FAIL] not a directory: {project}", file=sys.stderr)
        return 1

    metadata_dir = project / ".gencode-gov"
    if metadata_dir.is_symlink():
        print("[FAIL] refusing symlinked .gencode-gov directory", file=sys.stderr)
        return 1
    target = metadata_dir / "project.yaml"
    if target.is_symlink():
        print("[FAIL] refusing symlinked project declaration", file=sys.stderr)
        return 1
    if target.exists() and not args.force:
        print(
            f"[FAIL] project declaration already exists: {target} (use --force)",
            file=sys.stderr,
        )
        return 1

    templates_root = _project_template_root()
    available_profiles = list_profiles(templates_root)
    if args.profile not in available_profiles:
        available = ", ".join(available_profiles)
        print(
            f"[FAIL] unknown profile {args.profile!r}; available: {available}",
            file=sys.stderr,
        )
        return 1

    name = (args.name or project.name).strip()
    if not name:
        print("[FAIL] project name cannot be empty", file=sys.stderr)
        return 1
    identifier = args.identifier or re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    if len(identifier) < 2:
        identifier = f"{identifier or 'project'}-project"
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,62}", identifier):
        print(
            "[FAIL] identifier must match ^[a-z][a-z0-9-]{1,62}$",
            file=sys.stderr,
        )
        return 1

    try:
        detection = detect_languages(project)
        detected = [item.definition.id for item in detection.detected]
        declaration = {
            "project": {
                "name": name,
                "identifier": identifier,
                "type": args.project_type,
                "profile": args.profile,
                "risk_level": args.risk_level,
                "description": args.description or "",
            },
            "languages": {
                "primary": detected[0] if detected else "unknown",
                "secondary": detected[1:],
            },
            "lifecycle": {
                "current_stage": "development",
                "current_milestone": 2,
                "release_channel": "pre-release",
            },
            "gates": {
                "requirements_gate": "required",
                "testing_gate": "required",
                "security_gate": "required",
                "release_gate": "required",
            },
        }
        schema_path = templates_root / "schemas" / "project.schema.json"
        if not schema_path.is_file():
            raise OSError(f"project schema not found: {schema_path}")
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        jsonschema.validate(instance=declaration, schema=schema)
        metadata_dir.mkdir(parents=True, exist_ok=True)
        metadata_dir.resolve().relative_to(project)
        payload = yaml.safe_dump(declaration, sort_keys=False, allow_unicode=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=metadata_dir,
            prefix=".project-",
            suffix=".tmp",
            delete=False,
        ) as stream:
            stream.write(payload)
            temporary = Path(stream.name)
        temporary.replace(target)
    except (OSError, ValueError, jsonschema.ValidationError) as exc:
        print(f"[FAIL] project initialization failed: {exc}", file=sys.stderr)
        return 1

    print(f"[OK] project declaration created: {target}")
    print(f"  Profile: {args.profile}")
    print(f"  Languages: {', '.join(detected) if detected else 'unknown'}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    fmt = getattr(args, "format", "json") or "json"
    if fmt in {"html", "sarif"}:
        from gencode_gov.cli_extensions import render_extended_report_format

        project = Path(args.project).resolve()
        reports_dir = project / ".gencode-gov" / "reports"
        candidates = sorted(reports_dir.glob("*.json")) if reports_dir.is_dir() else []
        if not candidates:  # pragma: no cover
            print(f"[FAIL] no JSON assessment report found in {reports_dir}", file=sys.stderr)
            return 1
        data = json.loads(candidates[-1].read_text(encoding="utf-8"))
        out_arg = getattr(args, "output", None)
        out_path = Path(out_arg).resolve() if out_arg else None
        rc = render_extended_report_format(fmt, data, out_path, project)
        return 0 if rc is None else rc
    return _orig_cmd_report(args)


def _orig_cmd_report(args: argparse.Namespace) -> int:
    from gencode_gov.reporting.json_reporter import JsonReporter
    from gencode_gov.reporting.markdown_reporter import MarkdownReporter

    project = Path(args.project).resolve()
    if not project.is_dir():
        print(f"[FAIL] not a directory: {project}", file=sys.stderr)
        return 1
    fmt = args.format or "json"
    output = Path(args.output) if args.output else project / ".gencode-gov" / "reports"
    reporter = (
        JsonReporter() if fmt == "json" else MarkdownReporter() if fmt == "markdown" else None
    )
    if reporter is None:
        print(f"[FAIL] unknown format: {fmt}", file=sys.stderr)
        return 1
    commit_sha = _commit_sha(project)
    if commit_sha is None:
        return 1
    path = reporter.write(project, output, expected_commit_sha=commit_sha)
    print(f"[OK] report written to {path}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    from gencode_gov.evidence.collector import EvidenceCollector
    from gencode_gov.evidence.store import EvidenceStore
    from gencode_gov.security_audit.governance_bridge import SecurityAuditRunner
    from gencode_gov.verification.engine import VerificationEngine
    from gencode_gov.verification.runners.base import Runner
    from gencode_gov.verification.runners.mypy_runner import MypyRunner
    from gencode_gov.verification.runners.pytest_runner import PytestRunner
    from gencode_gov.verification.runners.ruff_runner import RuffRunner
    from gencode_gov.verification.runners.supply_chain_runner import (
        SupplyChainAttestationRunner,
        SyftRunner,
    )
    from gencode_gov.verification.runners.tsar_runner import TsarRunner

    project = Path(args.project).resolve()
    if not project.is_dir():
        print(f"[FAIL] not a directory: {project}", file=sys.stderr)
        return 1
    domain = args.domain or "all"
    runners_map: dict[str, tuple[Runner, ...]] = {
        "testing": (PytestRunner(),),
        "code-quality": (RuffRunner(), MypyRunner()),
        "software-security": (TsarRunner(),),
        "security-audit": (SecurityAuditRunner(),),
        "supply-chain": (SyftRunner(),),
        "release-attestations": (SupplyChainAttestationRunner(),),
    }
    domains: tuple[str, ...]
    if domain == "all":
        # Release supply-chain verification requires release artifacts and is
        # an explicit gate, not a local source-only default.
        domains = ("testing", "code-quality", "software-security", "supply-chain")
    elif domain in runners_map:
        domains = (domain,)
    else:
        print(f"[FAIL] unknown domain: {domain}", file=sys.stderr)
        return 1
    commit_sha = _commit_sha(project)
    if commit_sha is None:
        return 1
    engine = VerificationEngine(
        store=EvidenceStore(project),
        collector=EvidenceCollector(root=project),
    )
    runs = []
    for selected_domain in domains:
        run = engine.run(
            domain=selected_domain,
            commit_sha=commit_sha,
            runners=runners_map[selected_domain],
            project_root=project,
        )
        runs.append(run)
        print(f"Run:      {run.run_id}")
        print(f"Domain:   {run.domain}")
        print(f"Commit:   {run.commit_sha[:12]}")
        print(f"Status:   {run.status}")
        print(f"Evidence: {run.evidence_id}")
        for result in run.results:
            print(f"  [{result.runner}] {result.outcome.value}")
    return 0 if runs and all(run.status == "PASS" for run in runs) else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gencode-gov",
        description="GENCODE-GOV - AI-Agent-Generated Software Governance",
    )
    sub = parser.add_subparsers(dest="command")
    version = sub.add_parser("version", help="Print GENCODE-GOV version")
    version.add_argument("--json", action="store_true", help="Output as JSON")
    version.set_defaults(func=cmd_version)
    sub.add_parser("doctor", help="Check installation and environment").set_defaults(
        func=cmd_doctor
    )
    validate_p = sub.add_parser("validate", help="Validate manifest, schemas, and rules")
    validate_p.add_argument("--root", default=None, help="Optional repository root")
    validate_p.add_argument("--json", action="store_true")
    validate_p.set_defaults(func=cmd_validate)
    inspect = sub.add_parser("inspect", help="Inspect a project (languages, profile)")
    inspect.add_argument("project", nargs="?", default=".")
    inspect.add_argument("--json", action="store_true")
    inspect.add_argument("--tools", action="store_true")
    inspect.set_defaults(func=cmd_inspect)
    audit = sub.add_parser(
        "audit",
        help="Run domain verification or coverage-led security audit subcommands",
    )
    audit.add_argument("project", nargs="?", default=".")
    audit.add_argument("audit_target", nargs="?", default=None)
    audit.add_argument("--project", dest="project_flag", default=None)
    audit.add_argument("--domain", default="testing")
    audit.add_argument(
        "--profile",
        choices=["quick", "standard", "deep"],
        default="standard",
    )
    audit.add_argument("--scope", action="append", default=None)
    audit.add_argument("--output-dir", default=None)
    audit.add_argument("--audit-dir", default=None)
    audit.add_argument("--prior-dir", default=None)
    audit.add_argument("--current-dir", default=None)
    audit.add_argument("--verifier-id", default="independent-verifier-01")
    audit.add_argument("--base-commit", default=None)
    audit.add_argument("--head-commit", default=None)
    audit.add_argument("--max-units", type=int, default=None)
    audit.add_argument(
        "--sandbox-mode",
        choices=["auto", "required", "disabled"],
        default="auto",
    )
    audit.add_argument(
        "--format",
        dest="report_format",
        choices=["all", "json", "markdown"],
        default="all",
    )
    audit.add_argument(
        "--execution-mode",
        choices=[
            "single_process_deterministic",
            "multi_agent_independent_sessions",
            "auto",
        ],
        default="single_process_deterministic",
    )
    audit.add_argument(
        "--runtime",
        choices=[
            "auto",
            "python-isolated-worker",
            "claude-cli",
            "codex-cli",
            "gemini-cli",
            "command",
        ],
        default="auto",
    )
    audit.add_argument("--agent-cmd", default=None)
    audit.add_argument("--max-workers", type=int, default=4)
    audit.add_argument("--task-timeout", type=float, default=30.0)
    audit.add_argument("--max-retries", type=int, default=1)
    audit.add_argument("--resume", action="store_true")
    audit.add_argument("--record-evidence", action="store_true")
    audit.add_argument("--json", action="store_true")
    audit.set_defaults(func=cmd_audit)
    assess = sub.add_parser("assess", help="Compute engineering score and gate status")
    assess.add_argument("project", nargs="?", default=".")
    assess.add_argument("--json", action="store_true")
    assess.set_defaults(func=cmd_assess)
    install = sub.add_parser("install", help="Stage the agent governance pack")
    install.add_argument("--scope", choices=["project", "global"], default="project")
    install.add_argument("--project", default=".")
    install.add_argument("--force", action="store_true")
    install.set_defaults(func=cmd_install)
    project = sub.add_parser("project", help="Initialize and manage project configuration")
    project_sub = project.add_subparsers(dest="project_command")
    project_init = project_sub.add_parser("init", help="Create .gencode-gov/project.yaml")
    project_init.add_argument("project", nargs="?", default=".")
    project_init.add_argument("--name")
    project_init.add_argument("--identifier")
    project_init.add_argument(
        "--type",
        dest="project_type",
        choices=["library", "library-and-cli", "application", "service", "platform", "tool"],
        default="library",
    )
    project_init.add_argument("--profile", default="universal")
    project_init.add_argument(
        "--risk-level",
        choices=["low", "medium", "high", "critical"],
        default="medium",
    )
    project_init.add_argument("--description", default="")
    project_init.add_argument("--force", action="store_true")
    project_init.set_defaults(func=cmd_project_init)
    status = sub.add_parser("status", help="Summarize project configuration and evidence")
    status.add_argument("project", nargs="?", default=".")
    status.add_argument("--json", action="store_true")
    status.set_defaults(func=cmd_status)
    exceptions = sub.add_parser("exceptions", help="Inspect governance exceptions")
    exceptions_sub = exceptions.add_subparsers(dest="exceptions_command")
    exceptions_sub.required = True
    exceptions_list = exceptions_sub.add_parser("list", help="List registered exceptions")
    exceptions_list.add_argument("--registry")
    exceptions_list.add_argument("--json", action="store_true")
    exceptions_list.set_defaults(func=cmd_exceptions_list)

    report = sub.add_parser("report", help="Generate an engineering-quality report")
    report.add_argument("project", nargs="?", default=".")
    report.add_argument("--format", choices=["json", "markdown", "html", "sarif"], default="json")
    report.add_argument("--output")
    report.set_defaults(func=cmd_report)
    verify = sub.add_parser("verify", help="Run verification runners on a project")
    verify.add_argument("project", nargs="?", default=".")
    verify.add_argument("--domain", default="all")
    verify.set_defaults(func=cmd_verify)
    from gencode_gov.cli_extensions import register_extended_subcommands

    register_extended_subcommands(sub, _commit_sha)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 1
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
