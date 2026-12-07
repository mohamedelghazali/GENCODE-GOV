from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from gencode_gov.cli import _commit_sha, main
from gencode_gov.core.errors import EvidenceError
from gencode_gov.evidence.store import EvidenceStore


def _git_project(root: Path, *, with_tests: bool = False) -> None:
    git = shutil.which("git")
    if git is None:
        raise RuntimeError("git not available")
    root.mkdir(parents=True, exist_ok=True)
    (root / "src").mkdir(exist_ok=True)
    (root / "src" / "app.py").write_text("value = 1\n", encoding="utf-8")
    if with_tests:
        (root / "tests").mkdir()
        (root / "tests" / "test_app.py").write_text(
            "def test_value():\n    assert 1 == 1\n", encoding="utf-8"
        )

    def run(args: list[str]) -> None:
        subprocess.run(  # noqa: S603 - resolved git binary and fixed test arguments
            [git, *args], cwd=root, check=True, capture_output=True
        )

    run(["init", "-q"])
    run(["config", "user.email", "ci@example.com"])
    run(["config", "user.name", "CI"])
    run(["add", "."])
    run(["commit", "-q", "-m", "fixture"])


def test_version_text_json_and_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["version"]) == 0
    assert "GENCODE-GOV" in capsys.readouterr().out
    assert main(["version", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["identifier"] == "gencode-gov"
    assert main([]) == 1
    assert "usage:" in capsys.readouterr().out.lower()


def test_commit_sha_missing_git_and_git_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("gencode_gov.cli.shutil.which", lambda _name: None)
    assert _commit_sha(tmp_path) is None
    assert "not found" in capsys.readouterr().err
    monkeypatch.setattr("gencode_gov.cli.shutil.which", lambda _name: "/usr/bin/git")

    def fail(*args: object, **kwargs: object) -> None:
        raise OSError("git unavailable")

    monkeypatch.setattr("gencode_gov.cli.subprocess.run", fail)
    assert _commit_sha(tmp_path) is None
    assert "cannot resolve commit SHA" in capsys.readouterr().err


def test_assess_fails_closed_without_rule_outcomes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = EvidenceStore(tmp_path)
    artifact = tmp_path / "test-report.json"
    artifact.write_text('{"tests": 1, "failures": 0}', encoding="utf-8")
    store.write(
        "testing",
        {
            "evidence_id": "EVID-ASSESS",
            "source": "gencode-gov",
            "source_version": "0.1.0",
            "commit_sha": "a" * 40,
            "executed_at": datetime.now(UTC).isoformat(),
            "status": "PASS",
            "artifacts": [
                {
                    "path": artifact.name,
                    "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                }
            ],
        },
    )
    assert main(["assess", str(tmp_path)]) == 1
    output = capsys.readouterr().out
    assert "Evidence records inspected: 1" in output
    assert "Gates:" in output and "[BLOCKED]" in output
    assert "no score or readiness level has been computed" in output
    assert "Score:" not in output and "Level:" not in output
    assert main(["assess", str(tmp_path / "missing")]) == 1
    assert "not a directory" in capsys.readouterr().err


def test_report_writes_json_and_markdown(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("gencode_gov.cli._commit_sha", lambda _project: "a" * 40)
    store = EvidenceStore(tmp_path)
    artifact = tmp_path / "report-evidence.txt"
    artifact.write_text("verified report evidence", encoding="utf-8")
    store.write(
        "testing",
        {
            "evidence_id": "EVID-REPORT",
            "source": "gencode-gov",
            "source_version": "0.1.0.dev1",
            "commit_sha": "a" * 40,
            "executed_at": datetime.now(UTC).isoformat(),
            "status": "PASS",
            "artifacts": [
                {
                    "path": artifact.name,
                    "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                }
            ],
        },
    )
    assert main(["report", str(tmp_path)]) == 0
    assert "report.json" in capsys.readouterr().out
    assert (tmp_path / ".gencode-gov" / "reports" / "report.json").is_file()
    output = tmp_path / "custom-reports"
    assert main(["report", str(tmp_path), "--format", "markdown", "--output", str(output)]) == 0
    assert "report.md" in capsys.readouterr().out
    assert (output / "report.md").is_file()


def test_report_rejects_missing_project_and_missing_evidence(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("gencode_gov.cli._commit_sha", lambda _project: "a" * 40)
    assert main(["report", str(tmp_path / "missing")]) == 1
    assert "not a directory" in capsys.readouterr().err
    with pytest.raises(EvidenceError, match="no evidence"):
        main(["report", str(tmp_path)])


def test_audit_passes_with_committed_tests(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _git_project(tmp_path, with_tests=True)
    assert main(["audit", str(tmp_path), "--domain", "testing"]) == 0
    output = capsys.readouterr().out
    assert "Status:   PASS" in output
    assert "Evidence:" in output


def test_audit_rejects_invalid_project_and_git_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["audit", str(tmp_path / "missing")]) == 1
    assert "not a directory" in capsys.readouterr().err
    _git_project(tmp_path)

    def fail_git(*args: object, **kwargs: object) -> None:
        raise OSError("git unavailable")

    monkeypatch.setattr("gencode_gov.cli.subprocess.run", fail_git)
    assert main(["audit", str(tmp_path)]) == 1
    assert "cannot resolve commit SHA" in capsys.readouterr().err


def test_doctor_reports_success_and_missing_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("gencode_gov.cli._repo_root", lambda: tmp_path)
    (tmp_path / "VERSION").write_text("1.0.0", encoding="utf-8")
    (tmp_path / "README.md").write_text("# GENCODE-GOV", encoding="utf-8")
    (tmp_path / "AGENTS.md").write_text("# Agents", encoding="utf-8")
    manifest = tmp_path / "manifest"
    manifest.mkdir()
    names = ("system", "products", "integrations", "languages", "standards", "compatibility")
    refs = {name: f"{name}.yaml" for name in names}
    (manifest / "index.yaml").write_text(yaml.safe_dump({"files": refs}), encoding="utf-8")
    for name in names:
        value = {"system": {"name": "GENCODE-GOV", "identifier": "gencode-gov", "version": "1.0.0"}}
        (manifest / f"{name}.yaml").write_text(yaml.safe_dump(value), encoding="utf-8")
    monkeypatch.setattr(
        "gencode_gov.integrations.tsar.adapter.TsarAdapter.health_check", lambda _self: False
    )
    assert main(["doctor"]) == 0
    output = capsys.readouterr().out
    assert "doctor — OK" in output and "TSAR is not available" in output
    (tmp_path / "AGENTS.md").unlink()
    assert main(["doctor"]) == 1
    assert "missing required file" in capsys.readouterr().out


def test_audit_security_domain_uses_tsar_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from gencode_gov.verification.runners.tsar_runner import TsarRunner

    _git_project(tmp_path)
    monkeypatch.setattr("gencode_gov.cli._commit_sha", lambda _project: "a" * 40)
    captured: list[type] = []

    def fake_run(_self, *, runners, **_kwargs):
        captured.extend(type(runner) for runner in runners)
        return SimpleNamespace(
            run_id="RUN-SECURITY",
            domain="software-security",
            commit_sha="a" * 40,
            status="BLOCKED",
            evidence_id="EVID-SECURITY",
            results=[],
        )

    monkeypatch.setattr("gencode_gov.verification.engine.VerificationEngine.run", fake_run)
    assert main(["audit", str(tmp_path), "--domain", "software-security"]) == 1
    assert captured == [TsarRunner]


def test_report_returns_failure_when_commit_cannot_be_resolved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setattr("gencode_gov.cli._commit_sha", lambda _project: None)
    assert main(["report", str(project)]) == 1


def test_verify_supply_chain_domain_uses_real_assurance_runners(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from gencode_gov.verification.runners.supply_chain_runner import SyftRunner

    _git_project(tmp_path)
    monkeypatch.setattr("gencode_gov.cli._commit_sha", lambda _project: "a" * 40)
    captured: list[type] = []

    def fake_run(_self, *, runners, **_kwargs):
        captured.extend(type(runner) for runner in runners)
        return SimpleNamespace(
            run_id="RUN-SUPPLY-CHAIN",
            domain="supply-chain",
            commit_sha="a" * 40,
            status="BLOCKED",
            evidence_id="EVID-SUPPLY-CHAIN",
            results=[],
        )

    monkeypatch.setattr("gencode_gov.verification.engine.VerificationEngine.run", fake_run)
    assert main(["verify", str(tmp_path), "--domain", "supply-chain"]) == 1
    assert captured == [SyftRunner]


def test_verify_release_attestations_uses_release_verifier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from gencode_gov.verification.runners.supply_chain_runner import SupplyChainAttestationRunner

    _git_project(tmp_path)
    monkeypatch.setattr("gencode_gov.cli._commit_sha", lambda _project: "a" * 40)
    captured: list[type] = []

    def fake_run(_self, *, runners, **_kwargs):
        captured.extend(type(runner) for runner in runners)
        return SimpleNamespace(
            run_id="RUN-RELEASE-ATTEST",
            domain="release-attestations",
            commit_sha="a" * 40,
            status="BLOCKED",
            evidence_id="EVID-RELEASE-ATTEST",
            results=[],
        )

    monkeypatch.setattr("gencode_gov.verification.engine.VerificationEngine.run", fake_run)
    assert main(["verify", str(tmp_path), "--domain", "release-attestations"]) == 1
    assert captured == [SupplyChainAttestationRunner]


def test_verify_all_includes_local_sbom_but_not_release_only_attestations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from gencode_gov.verification.runners.mypy_runner import MypyRunner
    from gencode_gov.verification.runners.pytest_runner import PytestRunner
    from gencode_gov.verification.runners.ruff_runner import RuffRunner
    from gencode_gov.verification.runners.supply_chain_runner import SyftRunner
    from gencode_gov.verification.runners.tsar_runner import TsarRunner

    _git_project(tmp_path)
    monkeypatch.setattr("gencode_gov.cli._commit_sha", lambda _project: "a" * 40)
    captured: list[tuple[str, list[type]]] = []

    def fake_run(_self, *, domain, runners, **_kwargs):
        captured.append((domain, [type(runner) for runner in runners]))
        return SimpleNamespace(
            run_id=f"RUN-{domain}",
            domain=domain,
            commit_sha="a" * 40,
            status="PASS",
            evidence_id=f"EVID-{domain.upper().replace('-', '-')}",
            results=[],
        )

    monkeypatch.setattr("gencode_gov.verification.engine.VerificationEngine.run", fake_run)
    assert main(["verify", str(tmp_path), "--domain", "all"]) == 0
    assert [domain for domain, _ in captured] == [
        "testing",
        "code-quality",
        "software-security",
        "supply-chain",
    ]
    assert captured[0][1] == [PytestRunner]
    assert captured[1][1] == [RuffRunner, MypyRunner]
    assert captured[2][1] == [TsarRunner]
    assert captured[3][1] == [SyftRunner]
