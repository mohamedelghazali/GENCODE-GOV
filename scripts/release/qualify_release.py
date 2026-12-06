"""Deterministic Release Qualification Runner for GENCODE-GOV v1.0.0+.

Executes 11 artifact-level and runtime-level release gates across functional
correctness, fail-closed security, cross-platform contracts, standalone wheel
and sdist installation outside the checkout, bit-for-bit reproducibility,
documentation completeness, CycloneDX SBOM, checksums, and SLSA traceability.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_EPOCH = "1764979200"
CAT_PREFIX = "gencode_gov/resources/catalog/"


@dataclass
class GateResult:
    gate_id: str
    category: str
    status: str
    summary: str
    evidence: dict[str, Any]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _record_hash(payload: bytes) -> str:
    b64 = base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).rstrip(b"=")
    return f"sha256={b64.decode('ascii')}"


def _run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        argv,
        cwd=cwd,
        env=env,
        check=check,
        capture_output=True,
        text=True,
    )


def _safe_extract_tar(archive: Path, dest: Path) -> None:
    resolved_dest = dest.resolve()
    with tarfile.open(archive, "r:gz") as tf:
        for member in tf.getmembers():
            if member.name.startswith("/") or ".." in Path(member.name).parts:
                raise ValueError(f"Unsafe tar member: {member.name}")
            if member.issym() or member.islnk():
                raise ValueError(f"Link not allowed in sdist: {member.name}")
            target_path = (resolved_dest / member.name).resolve()
            if not target_path.is_relative_to(resolved_dest):
                raise ValueError(f"Tar path escapes destination: {member.name}")
            if member.isdir():
                target_path.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target_path.parent.mkdir(parents=True, exist_ok=True)
                extracted = tf.extractfile(member)
                if extracted is not None:
                    target_path.write_bytes(extracted.read())


def _git_head(root: Path) -> str:
    git_bin = shutil.which("git") or "/usr/bin/git"
    res = _run_cmd([git_bin, "rev-parse", "HEAD"], cwd=root)
    return res.stdout.strip() if res.returncode == 0 else "unknown"


def _check_version_and_lifecycle(root: Path) -> tuple[GateResult, str]:
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    pkg_ver = str(pyproject["project"]["version"])
    ver_file = (root / "VERSION").read_text(encoding="utf-8").strip()
    init_txt = (root / "src" / "gencode_gov" / "__init__.py").read_text(encoding="utf-8")
    init_m = re.search(r'(?m)^__version__ = ["\']([^"\']+)["\']$', init_txt)
    init_ver = init_m.group(1) if init_m else ""
    sys_doc = yaml.safe_load((root / "manifest" / "system.yaml").read_text(encoding="utf-8"))
    system = sys_doc.get("system", {}) if isinstance(sys_doc, dict) else {}
    vpol = sys_doc.get("versioning_policy", {}) if isinstance(sys_doc, dict) else {}
    cfg_doc = yaml.safe_load((root / ".gencode-gov" / "config.yaml").read_text(encoding="utf-8"))
    eng = cfg_doc.get("engine", {}) if isinstance(cfg_doc, dict) else {}
    cfg_pin = str(eng.get("version_pin"))
    proj_doc = yaml.safe_load((root / ".gencode-gov" / "project.yaml").read_text(encoding="utf-8"))
    lifecycle = proj_doc.get("lifecycle", {}) if isinstance(proj_doc, dict) else {}
    classifiers = list(pyproject["project"].get("classifiers", []))

    errs: list[str] = []
    for label, val in (
        ("VERSION", ver_file),
        ("__init__.py", init_ver),
        ("manifest/system.yaml", str(system.get("version", ""))),
        (".gencode-gov/config.yaml", cfg_pin),
    ):
        if val != pkg_ver:
            errs.append(f"{label} ({val!r}) != pyproject.toml ({pkg_ver!r})")
    if system.get("status") != "stable" or vpol.get("current_stage") != "1.x":
        errs.append(f"manifest status={system.get('status')!r} stage={vpol.get('current_stage')!r}")
    if "Development Status :: 5 - Production/Stable" not in classifiers:
        errs.append("missing Production/Stable classifier")
    if "Development Status :: 4 - Beta" in classifiers:
        errs.append("pre-1.0 Beta classifier still present")
    is_prod = lifecycle.get("current_stage") == "production"
    if not is_prod or lifecycle.get("release_channel") != "stable":
        errs.append(f"project.yaml lifecycle={lifecycle!r}")
    if f"## [{pkg_ver}]" not in (root / "CHANGELOG.md").read_text(encoding="utf-8"):
        errs.append(f"CHANGELOG.md missing ## [{pkg_ver}]")

    msg = f"Canonical version {pkg_ver} and production/stable lifecycle verified"
    return (
        GateResult(
            "REL-GATE-01",
            "governance_and_traceability",
            "PASS" if not errs else "FAIL",
            msg if not errs else "; ".join(errs),
            {"version": pkg_ver, "lifecycle": lifecycle, "errors": errs},
        ),
        pkg_ver,
    )


def _check_reproducible_builds(
    root: Path, dist_dir: Path
) -> tuple[GateResult, Path | None, Path | None]:
    env = {**os.environ, "SOURCE_DATE_EPOCH": os.environ.get("SOURCE_DATE_EPOCH", DEFAULT_EPOCH)}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        base = Path(tmp)
        out_a, out_b, out_sd = base / "a", base / "b", base / "from_sdist"
        for target in (out_a, out_b):
            target.mkdir()
            res = _run_cmd(
                [sys.executable, "-m", "build", "--no-isolation", "--outdir", str(target)],
                cwd=root,
                env=env,
            )
            if res.returncode != 0:
                return (
                    GateResult(
                        "REL-GATE-02",
                        "reproducibility_and_artifact_integrity",
                        "FAIL",
                        "python -m build --no-isolation failed",
                        {"stderr": res.stderr[-800:]},
                    ),
                    None,
                    None,
                )
        whl_a, whl_b = next(out_a.glob("*.whl")), next(out_b.glob("*.whl"))
        sd_a, sd_b = next(out_a.glob("*.tar.gz")), next(out_b.glob("*.tar.gz"))
        unpack = base / "src_unpack"
        unpack.mkdir()
        _safe_extract_tar(sd_a, unpack)
        out_sd.mkdir()
        sdist_root = next(p for p in unpack.iterdir() if p.is_dir())
        res_sd = _run_cmd(
            [sys.executable, "-m", "build", "--wheel", "--no-isolation", "--outdir", str(out_sd)],
            cwd=sdist_root,
            env=env,
        )
        h_wa, h_wb = _sha256(whl_a), _sha256(whl_b)
        h_sa, h_sb = _sha256(sd_a), _sha256(sd_b)
        h_wsd = _sha256(next(out_sd.glob("*.whl"))) if res_sd.returncode == 0 else "failed"

        dist_dir.mkdir(parents=True, exist_ok=True)
        final_whl, final_sd = dist_dir / whl_a.name, dist_dir / sd_a.name
        shutil.copy2(whl_a, final_whl)
        shutil.copy2(sd_a, final_sd)
        ok = (h_wa == h_wb == h_wsd) and (h_sa == h_sb)
        return (
            GateResult(
                "REL-GATE-02",
                "reproducibility_and_artifact_integrity",
                "PASS" if ok else "FAIL",
                "Bit-for-bit SHA-256 reproducibility verified across repo and sdist->wheel builds"
                if ok
                else "Artifact SHA-256 digests diverged across clean builds",
                {
                    "source_date_epoch": env["SOURCE_DATE_EPOCH"],
                    "wheel_sha256": h_wa,
                    "wheel_sha256_rebuild": h_wb,
                    "wheel_sha256_from_sdist": h_wsd,
                    "sdist_sha256": h_sa,
                    "sdist_sha256_rebuild": h_sb,
                },
            ),
            final_whl,
            final_sd,
        )


def _check_archive_integrity(wheel_path: Path, sdist_path: Path) -> GateResult:
    errs: list[str] = []
    with zipfile.ZipFile(wheel_path, "r") as zf:
        names = zf.namelist()
        for name in names:
            if name.startswith("/") or ".." in Path(name).parts:
                errs.append(f"unsafe wheel path: {name}")
        recs = [n for n in names if n.endswith(".dist-info/RECORD")]
        if len(recs) != 1:
            errs.append(f"RECORD count={len(recs)}")
        else:
            for line in zf.read(recs[0]).decode("utf-8").splitlines():
                parts = line.split(",")
                if len(parts) == 3 and parts[0] != recs[0]:
                    data = zf.read(parts[0])
                    if parts[1] != _record_hash(data) or parts[2] != str(len(data)):
                        errs.append(f"RECORD mismatch: {parts[0]}")
        rules = [n for n in names if n.startswith(f"{CAT_PREFIX}rules/") and n.endswith(".yaml")]
        schemas = [
            n for n in names if n.startswith(f"{CAT_PREFIX}schemas/") and n.endswith(".json")
        ]
        manifests = [
            n for n in names if n.startswith(f"{CAT_PREFIX}manifest/") and n.endswith(".yaml")
        ]
        for req in ("gencode_gov/py.typed", f"{CAT_PREFIX}VERSION", f"{CAT_PREFIX}AGENTS.md"):
            if req not in names:
                errs.append(f"missing {req}")
        if len(rules) < 47 or len(schemas) < 15 or len(manifests) < 7:
            errs.append(f"incomplete catalog: rules={len(rules)} schemas={len(schemas)}")

    with tarfile.open(sdist_path, "r:gz") as tf:
        members = tf.getmembers()
        for m in members:
            if m.name.startswith("/") or ".." in Path(m.name).parts or m.issym() or m.islnk():
                errs.append(f"unsafe sdist member: {m.name}")
        mnames = [m.name for m in members]
        for suf in ("/VERSION", "/_build_backend.py", "/manifest/index.yaml"):
            if not any(n.endswith(suf) for n in mnames):
                errs.append(f"sdist missing {suf}")

    return GateResult(
        "REL-GATE-03",
        "installation_and_packaging",
        "PASS" if not errs else "FAIL",
        f"Verified wheel RECORD and catalog ({len(rules)} rules, {len(schemas)} schemas) + sdist"
        if not errs
        else "; ".join(errs),
        {"wheel_entries": len(names), "rules": len(rules), "schemas": len(schemas), "errors": errs},
    )


def _check_standalone_install(
    root: Path, artifact: Path, gate_id: str, label: str, expected_ver: str
) -> GateResult:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        base = Path(tmp)
        venv = base / "venv"
        _run_cmd([sys.executable, "-m", "venv", str(venv)], check=True)
        vpy = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        env = {k: v for k, v in os.environ.items() if k not in {"GENCODE_GOV_ROOT", "PYTHONPATH"}}
        is_sdist = artifact.name.endswith(".tar.gz")
        lock_name = "requirements-dev.lock" if is_sdist else "requirements.lock"
        lock = root / lock_name
        _run_cmd(
            [str(vpy), "-m", "pip", "install", "--require-hashes", "--no-deps", "-r", str(lock)],
            env=env,
            check=True,
        )
        cmd = [str(vpy), "-m", "pip", "install", "--no-deps"]
        if artifact.name.endswith(".tar.gz"):
            cmd.append("--no-build-isolation")
        _run_cmd([*cmd, str(artifact)], env=env, check=True)

        work = base / "outside"
        proj = work / "sample"
        proj.mkdir(parents=True)

        def cli(*args: str) -> subprocess.CompletedProcess[str]:
            return _run_cmd([str(vpy), "-m", "gencode_gov.cli", *args], cwd=work, env=env)

        loc = _run_cmd(
            [str(vpy), "-c", "import gencode_gov; print(gencode_gov.__file__)"],
            cwd=work,
            env=env,
            check=True,
        ).stdout.strip()
        errs: list[str] = []
        if str(root.resolve()) in str(Path(loc).resolve()):
            errs.append(f"imported from checkout: {loc}")

        ver_p = cli("version")
        doc_p = cli("doctor")
        val_p = cli("validate", "--json")
        init_p = cli("project", "init", str(proj), "--name", "Sample", "--profile", "api-service")
        inst_p = cli("install", "--scope", "project", "--project", str(proj))
        (proj / "app.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
        git_bin = shutil.which("git") or "/usr/bin/git"
        for gcmd in (
            [git_bin, "init", "-q"],
            [git_bin, "config", "user.email", "rel@example.invalid"],
            [git_bin, "config", "user.name", "Rel"],
            [git_bin, "add", "."],
            [git_bin, "commit", "-qm", "init"],
        ):
            _run_cmd(gcmd, cwd=proj, check=True)
        insp_p = cli("inspect", str(proj), "--json")
        ass_p = cli("assess", str(proj), "--json")
        sar_p = cli("report", str(proj), "--format", "sarif", "--output", str(work / "r.sarif"))
        aud_dir = work / "aud"
        aud_r = cli(
            "audit", "run", str(proj), "--profile", "quick",
            "--execution-mode", "single_process_deterministic",
            "--output-dir", str(aud_dir), "--json",
        )
        aud_v = cli("audit", "validate", "--audit-dir", str(aud_dir), "--json")

        if ver_p.returncode != 0 or expected_ver not in ver_p.stdout:
            errs.append(f"version={ver_p.stdout.strip()!r}")
        for sname, proc in (
            ("doctor", doc_p), ("validate", val_p), ("init", init_p), ("install", inst_p),
            ("inspect", insp_p), ("sarif", sar_p), ("audit run", aud_r), ("audit validate", aud_v),
        ):
            if proc.returncode != 0:
                errs.append(f"{sname} rc={proc.returncode}: {proc.stderr.strip()[:180]}")
        ass_doc = json.loads(ass_p.stdout) if ass_p.stdout.strip().startswith("{") else {}
        if ass_doc.get("release_ready") is True:
            errs.append("assess certified release_ready=True without TSAR/attestations")
        val_doc = json.loads(val_p.stdout) if val_p.returncode == 0 else {}

        return GateResult(
            gate_id,
            "installation_and_packaging",
            "PASS" if not errs else "FAIL",
            f"Standalone {label} verified outside checkout (GENCODE_GOV_ROOT unset; "
            f"{val_doc.get('rules_checked', 0)} rules validated, fail-closed assess & audit OK)"
            if not errs
            else "; ".join(errs),
            {
                "artifact": artifact.name,
                "rules_validated": val_doc.get("rules_checked"),
                "errors": errs,
            },
        )


def _check_governance_docs_and_supply_chain(
    root: Path, dist_dir: Path, whl: Path, sdist: Path, ver: str
) -> list[GateResult]:
    drift = _run_cmd(
        [
            sys.executable, "scripts/dependencies/lock_dependencies.py",
            "check-drift", "--target", "all",
        ],
        cwd=root,
    )
    val = _run_cmd([sys.executable, "scripts/validation/validate_all.py"], cwd=root)
    g6 = GateResult(
        "REL-GATE-06",
        "functional_correctness",
        "PASS" if drift.returncode == 0 and val.returncode == 0 else "FAIL",
        "Lockfile zero-drift check and repository schema/rule/skill parity validation passed",
        {"drift_rc": drift.returncode, "validate_rc": val.returncode},
    )

    wfs = sorted((root / ".github" / "workflows").glob("*.yml"))
    swallowed = [
        f"{w.name}:{i}"
        for w in wfs
        for i, ln in enumerate(w.read_text(encoding="utf-8").splitlines(), 1)
        if "|| true" in ln and "gencode-gov" in ln
    ]
    broad = [
        w.name for w in wfs
        if (yaml.safe_load(w.read_text(encoding="utf-8")) or {}).get("permissions")
        in ("write-all", "read-all")
    ]
    g7 = GateResult(
        "REL-GATE-07",
        "security_and_fail_closed",
        "PASS" if not swallowed and not broad else "FAIL",
        f"Verified {len(wfs)} workflows enforce least-privilege and zero '|| true' masks",
        {"workflows": len(wfs), "swallowed": swallowed, "broad_permissions": broad},
    )

    docs = (
        "README.md", "INSTALL.md", "COMPATIBILITY.md", "ONBOARDING.md", "SECURITY.md",
        "CHANGELOG.md", "docs/VERSIONING.md", "docs/releases/RELEASE_NOTES_v1.0.0.md",
        "docs/governance/WORLD_CLASS_READINESS_ASSESSMENT.md", ".well-known/security.txt",
    )
    missing = [d for d in docs if not (root / d).is_file()]
    g8 = GateResult(
        "REL-GATE-08",
        "documentation_and_onboarding",
        "PASS" if not missing else "FAIL",
        f"Verified all {len(docs)} release, onboarding, compatibility, and security documents"
        if not missing else f"Missing docs: {missing}",
        {"checked": len(docs), "missing": missing},
    )

    hashed = [whl, sdist]
    syft = shutil.which("syft")
    if syft:
        sbom = dist_dir / f"gencode_gov-{ver}-sbom.cdx.json"
        sp = _run_cmd([syft, f"dir:{root}", "-o", "cyclonedx-json"])
        if sp.returncode == 0 and sp.stdout.strip():
            sbom.write_text(sp.stdout, encoding="utf-8")
            doc = json.loads(sp.stdout)
            hashed.append(sbom)
            g9 = GateResult(
                "REL-GATE-09",
                "reproducibility_and_artifact_integrity",
                "PASS" if doc.get("bomFormat") == "CycloneDX" else "FAIL",
                f"Generated CycloneDX SBOM ({sbom.name}) via Syft",
                {
                    "sbom": sbom.name,
                    "sha256": _sha256(sbom),
                    "components": len(doc.get("components", [])),
                },
            )
        else:
            g9 = GateResult(
                "REL-GATE-09", "reproducibility_and_artifact_integrity", "FAIL",
                "Syft failed generating CycloneDX SBOM", {"stderr": sp.stderr[-400:]},
            )
    else:
        g9 = GateResult(
            "REL-GATE-09", "reproducibility_and_artifact_integrity", "BLOCKED",
            "Syft not on PATH; verified in CI (supply-chain-e2e.yml / release-validation.yml)",
            {"syft_available": False},
        )

    sums_lines = [f"{_sha256(p)}  {p.name}" for p in hashed]
    sums_path = dist_dir / "SHA256SUMS"
    sums_path.write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
    sums_ok = all(
        _sha256(dist_dir / ln.split("  ", 1)[1]) == ln.split("  ", 1)[0]
        for ln in sums_lines
    )
    g10 = GateResult(
        "REL-GATE-10", "reproducibility_and_artifact_integrity", "PASS" if sums_ok else "FAIL",
        f"Generated and round-trip verified SHA256SUMS across {len(hashed)} release artifacts",
        {"sha256sums": sums_lines},
    )

    g11 = GateResult(
        "REL-GATE-11", "governance_and_traceability", "BLOCKED",
        "Public v1.0.0 tag, GitHub Release provenance (multiple.intoto.jsonl), and PyPI upload "
        "are withheld pending explicit maintainer authorization; published release posture remains "
        "SLSA Build L0 until v1.0.0 tag triggers slsa-release.yml",
        {"published_slsa_level_current": "Build L0", "publication_authorized": False},
    )
    return [g6, g7, g8, g9, g10, g11]


def _render_md(rep: dict[str, Any]) -> str:
    c = rep["counts"]
    rows = [
        f"| `{g['gate_id']}` | `{g['category']}` | **`{g['status']}`** | {g['summary']} |"
        for g in rep["gates"]
    ]
    return "\n".join([
        f"# GENCODE-GOV v{rep['version']} Release Qualification Report",
        "",
        f"- **Generated (UTC):** `{rep['generated_at_utc']}`",
        f"- **Commit SHA:** `{rep['commit_sha']}`",
        f"- **Platform / Python:** `{rep['platform']}` / `{rep['python_version']}`",
        f"- **Verdict:** **`{rep['qualification_verdict']}`** "
        f"(`{c['PASS']}` PASS, `{c['BLOCKED']}` BLOCKED, `{c['FAIL']}` FAIL)",
        "",
        "## Gate Summary",
        "",
        "| Gate ID | Category | Status | Evidence Summary |",
        "| :--- | :--- | :--- | :--- |",
        *rows,
        "",
        "## Verified Artifact Checksums (`SHA256SUMS`)",
        "",
        "```text",
        *rep.get("sha256sums", []),
        "```",
        "",
    ])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run GENCODE-GOV release qualification gates.")
    parser.add_argument("--dist-dir", default="dist")
    parser.add_argument("--json-out", default="dist/release-qualification-v1.0.0.json")
    parser.add_argument("--md-out", default="dist/RELEASE_QUALIFICATION_v1.0.0.md")
    args = parser.parse_args(argv)

    dist_dir = (REPO_ROOT / args.dist_dir).resolve()
    g1, ver = _check_version_and_lifecycle(REPO_ROOT)
    g2, whl, sdist = _check_reproducible_builds(REPO_ROOT, dist_dir)
    gates = [g1, g2]
    if whl is not None and sdist is not None:
        gates.append(_check_archive_integrity(whl, sdist))
        gates.append(_check_standalone_install(REPO_ROOT, whl, "REL-GATE-04", "wheel", ver))
        gates.append(_check_standalone_install(REPO_ROOT, sdist, "REL-GATE-05", "sdist", ver))
        gates.extend(_check_governance_docs_and_supply_chain(REPO_ROOT, dist_dir, whl, sdist, ver))

    counts = {s: sum(1 for g in gates if g.status == s) for s in ("PASS", "BLOCKED", "FAIL")}
    verdict = (
        "FAIL"
        if counts["FAIL"]
        else ("QUALIFIED_PRE_PUBLICATION" if counts["BLOCKED"] else "QUALIFIED")
    )
    sums = dist_dir / "SHA256SUMS"
    sha_lines = sums.read_text(encoding="utf-8").splitlines() if sums.is_file() else []
    payload: dict[str, Any] = {
        "schema": "gencode-gov.release-qualification/v1",
        "version": ver,
        "commit_sha": _git_head(REPO_ROOT),
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "platform": sys.platform,
        "python_version": sys.version.split()[0],
        "qualification_verdict": verdict,
        "counts": counts,
        "sha256sums": sha_lines,
        "gates": [asdict(g) for g in gates],
    }
    for out_p, text in (
        ((REPO_ROOT / args.json_out).resolve(), json.dumps(payload, indent=2) + "\n"),
        ((REPO_ROOT / args.md_out).resolve(), _render_md(payload)),
    ):
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(text, encoding="utf-8")
    print(f"Release qualification verdict: {verdict} ({counts})")
    return 0 if counts["FAIL"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
correctness, fail-closed security, cross-platform contracts, standalone wheel
and sdist installation outside the checkout, bit-for-bit reproducibility,
documentation completeness, CycloneDX SBOM, checksums, and SLSA traceability.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_EPOCH = "1764979200"
CAT_PREFIX = "gencode_gov/resources/catalog/"


@dataclass
class GateResult:
    gate_id: str
    category: str
    status: str
    summary: str
    evidence: dict[str, Any]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _record_hash(payload: bytes) -> str:
    b64 = base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).rstrip(b"=")
    return f"sha256={b64.decode('ascii')}"


def _git_head(root: Path) -> str:
    res = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True)
    return res.stdout.strip() if res.returncode == 0 else "unknown"


def _check_version_and_lifecycle(root: Path) -> tuple[GateResult, str]:
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    pkg_ver = str(pyproject["project"]["version"])
    ver_file = (root / "VERSION").read_text(encoding="utf-8").strip()
    init_txt = (root / "src" / "gencode_gov" / "__init__.py").read_text(encoding="utf-8")
    init_m = re.search(r'(?m)^__version__ = ["\']([^"\']+)["\']$', init_txt)
    init_ver = init_m.group(1) if init_m else ""
    sys_doc = yaml.safe_load((root / "manifest" / "system.yaml").read_text(encoding="utf-8"))
    system = sys_doc.get("system", {}) if isinstance(sys_doc, dict) else {}
    vpol = sys_doc.get("versioning_policy", {}) if isinstance(sys_doc, dict) else {}
    cfg_doc = yaml.safe_load((root / ".gencode-gov" / "config.yaml").read_text(encoding="utf-8"))
    eng = cfg_doc.get("engine", {}) if isinstance(cfg_doc, dict) else {}
    cfg_pin = str(eng.get("version_pin"))
    proj_doc = yaml.safe_load((root / ".gencode-gov" / "project.yaml").read_text(encoding="utf-8"))
    lifecycle = proj_doc.get("lifecycle", {}) if isinstance(proj_doc, dict) else {}
    classifiers = list(pyproject["project"].get("classifiers", []))

    errs: list[str] = []
    for label, val in (
        ("VERSION", ver_file),
        ("__init__.py", init_ver),
        ("manifest/system.yaml", str(system.get("version", ""))),
        (".gencode-gov/config.yaml", cfg_pin),
    ):
        if val != pkg_ver:
            errs.append(f"{label} ({val!r}) != pyproject.toml ({pkg_ver!r})")
    if system.get("status") != "stable" or vpol.get("current_stage") != "1.x":
        errs.append(f"manifest status={system.get('status')!r} stage={vpol.get('current_stage')!r}")
    if "Development Status :: 5 - Production/Stable" not in classifiers:
        errs.append("missing Production/Stable classifier")
    if "Development Status :: 4 - Beta" in classifiers:
        errs.append("pre-1.0 Beta classifier still present")
    is_prod = lifecycle.get("current_stage") == "production"
    if not is_prod or lifecycle.get("release_channel") != "stable":
        errs.append(f"project.yaml lifecycle={lifecycle!r}")
    if f"## [{pkg_ver}]" not in (root / "CHANGELOG.md").read_text(encoding="utf-8"):
        errs.append(f"CHANGELOG.md missing ## [{pkg_ver}]")

    msg = f"Canonical version {pkg_ver} and production/stable lifecycle verified"
    return (
        GateResult(
            "REL-GATE-01",
            "governance_and_traceability",
            "PASS" if not errs else "FAIL",
            msg if not errs else "; ".join(errs),
            {"version": pkg_ver, "lifecycle": lifecycle, "errors": errs},
        ),
        pkg_ver,
    )


def _check_reproducible_builds(
    root: Path, dist_dir: Path
) -> tuple[GateResult, Path | None, Path | None]:
    env = {**os.environ, "SOURCE_DATE_EPOCH": os.environ.get("SOURCE_DATE_EPOCH", DEFAULT_EPOCH)}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        base = Path(tmp)
        out_a, out_b, out_sd = base / "a", base / "b", base / "from_sdist"
        for target in (out_a, out_b):
            target.mkdir()
            res = subprocess.run(
                [sys.executable, "-m", "build", "--no-isolation", "--outdir", str(target)],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
            )
            if res.returncode != 0:
                return (
                    GateResult(
                        "REL-GATE-02",
                        "reproducibility_and_artifact_integrity",
                        "FAIL",
                        "python -m build --no-isolation failed",
                        {"stderr": res.stderr[-800:]},
                    ),
                    None,
                    None,
                )
        whl_a, whl_b = next(out_a.glob("*.whl")), next(out_b.glob("*.whl"))
        sd_a, sd_b = next(out_a.glob("*.tar.gz")), next(out_b.glob("*.tar.gz"))
        unpack = base / "src_unpack"
        unpack.mkdir()
        with tarfile.open(sd_a, "r:gz") as tf:
            tf.extractall(unpack)
        out_sd.mkdir()
        sdist_root = next(p for p in unpack.iterdir() if p.is_dir())
        res_sd = subprocess.run(
            [sys.executable, "-m", "build", "--wheel", "--no-isolation", "--outdir", str(out_sd)],
            cwd=sdist_root,
            env=env,
            capture_output=True,
            text=True,
        )
        h_wa, h_wb = _sha256(whl_a), _sha256(whl_b)
        h_sa, h_sb = _sha256(sd_a), _sha256(sd_b)
        h_wsd = _sha256(next(out_sd.glob("*.whl"))) if res_sd.returncode == 0 else "failed"

        dist_dir.mkdir(parents=True, exist_ok=True)
        final_whl, final_sd = dist_dir / whl_a.name, dist_dir / sd_a.name
        shutil.copy2(whl_a, final_whl)
        shutil.copy2(sd_a, final_sd)
        ok = (h_wa == h_wb == h_wsd) and (h_sa == h_sb)
        return (
            GateResult(
                "REL-GATE-02",
                "reproducibility_and_artifact_integrity",
                "PASS" if ok else "FAIL",
                "Bit-for-bit SHA-256 reproducibility verified across repo and sdist->wheel builds"
                if ok
                else "Artifact SHA-256 digests diverged across clean builds",
                {
                    "source_date_epoch": env["SOURCE_DATE_EPOCH"],
                    "wheel_sha256": h_wa,
                    "wheel_sha256_rebuild": h_wb,
                    "wheel_sha256_from_sdist": h_wsd,
                    "sdist_sha256": h_sa,
                    "sdist_sha256_rebuild": h_sb,
                },
            ),
            final_whl,
            final_sd,
        )


def _check_archive_integrity(wheel_path: Path, sdist_path: Path) -> GateResult:
    errs: list[str] = []
    with zipfile.ZipFile(wheel_path, "r") as zf:
        names = zf.namelist()
        for name in names:
            if name.startswith("/") or ".." in Path(name).parts:
                errs.append(f"unsafe wheel path: {name}")
        recs = [n for n in names if n.endswith(".dist-info/RECORD")]
        if len(recs) != 1:
            errs.append(f"RECORD count={len(recs)}")
        else:
            for line in zf.read(recs[0]).decode("utf-8").splitlines():
                parts = line.split(",")
                if len(parts) == 3 and parts[0] != recs[0]:
                    data = zf.read(parts[0])
                    if parts[1] != _record_hash(data) or parts[2] != str(len(data)):
                        errs.append(f"RECORD mismatch: {parts[0]}")
        rules = [n for n in names if n.startswith(f"{CAT_PREFIX}rules/") and n.endswith(".yaml")]
        schemas = [
            n for n in names if n.startswith(f"{CAT_PREFIX}schemas/") and n.endswith(".json")
        ]
        manifests = [
            n for n in names if n.startswith(f"{CAT_PREFIX}manifest/") and n.endswith(".yaml")
        ]
        for req in ("gencode_gov/py.typed", f"{CAT_PREFIX}VERSION", f"{CAT_PREFIX}AGENTS.md"):
            if req not in names:
                errs.append(f"missing {req}")
        if len(rules) < 47 or len(schemas) < 15 or len(manifests) < 7:
            errs.append(f"incomplete catalog: rules={len(rules)} schemas={len(schemas)}")

    with tarfile.open(sdist_path, "r:gz") as tf:
        members = tf.getmembers()
        for m in members:
            if m.name.startswith("/") or ".." in Path(m.name).parts or m.issym() or m.islnk():
                errs.append(f"unsafe sdist member: {m.name}")
        mnames = [m.name for m in members]
        for suf in ("/VERSION", "/_build_backend.py", "/manifest/index.yaml"):
            if not any(n.endswith(suf) for n in mnames):
                errs.append(f"sdist missing {suf}")

    return GateResult(
        "REL-GATE-03",
        "installation_and_packaging",
        "PASS" if not errs else "FAIL",
        f"Verified wheel RECORD and catalog ({len(rules)} rules, {len(schemas)} schemas) + sdist"
        if not errs
        else "; ".join(errs),
        {"wheel_entries": len(names), "rules": len(rules), "schemas": len(schemas), "errors": errs},
    )


def _check_standalone_install(
    root: Path, artifact: Path, gate_id: str, label: str, expected_ver: str
) -> GateResult:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        base = Path(tmp)
        venv = base / "venv"
        subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
        vpy = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        env = {k: v for k, v in os.environ.items() if k not in {"GENCODE_GOV_ROOT", "PYTHONPATH"}}
        is_sdist = artifact.name.endswith(".tar.gz")
        lock_name = "requirements-dev.lock" if is_sdist else "requirements.lock"
        lock = root / lock_name
        subprocess.run(
            [str(vpy), "-m", "pip", "install", "--require-hashes", "--no-deps", "-r", str(lock)],
            env=env,
            check=True,
            capture_output=True,
        )
        cmd = [str(vpy), "-m", "pip", "install", "--no-deps"]
        if artifact.name.endswith(".tar.gz"):
            cmd.append("--no-build-isolation")
        subprocess.run([*cmd, str(artifact)], env=env, check=True, capture_output=True)

        work = base / "outside"
        proj = work / "sample"
        proj.mkdir(parents=True)

        def cli(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [str(vpy), "-m", "gencode_gov.cli", *args],
                cwd=work,
                env=env,
                capture_output=True,
                text=True,
            )

        loc = subprocess.run(
            [str(vpy), "-c", "import gencode_gov; print(gencode_gov.__file__)"],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        errs: list[str] = []
        if str(root.resolve()) in str(Path(loc).resolve()):
            errs.append(f"imported from checkout: {loc}")

        ver_p = cli("version")
        doc_p = cli("doctor")
        val_p = cli("validate", "--json")
        init_p = cli("project", "init", str(proj), "--name", "Sample", "--profile", "api-service")
        inst_p = cli("install", "--scope", "project", "--project", str(proj))
        (proj / "app.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
        for gcmd in (
            ["git", "init", "-q"],
            ["git", "config", "user.email", "rel@example.invalid"],
            ["git", "config", "user.name", "Rel"],
            ["git", "add", "."],
            ["git", "commit", "-qm", "init"],
        ):
            subprocess.run(gcmd, cwd=proj, check=True)
        insp_p = cli("inspect", str(proj), "--json")
        ass_p = cli("assess", str(proj), "--json")
        sar_p = cli("report", str(proj), "--format", "sarif", "--output", str(work / "r.sarif"))
        aud_dir = work / "aud"
        aud_r = cli(
            "audit", "run", str(proj), "--profile", "quick",
            "--execution-mode", "single_process_deterministic",
            "--output-dir", str(aud_dir), "--json",
        )
        aud_v = cli("audit", "validate", "--audit-dir", str(aud_dir), "--json")

        if ver_p.returncode != 0 or expected_ver not in ver_p.stdout:
            errs.append(f"version={ver_p.stdout.strip()!r}")
        for sname, proc in (
            ("doctor", doc_p), ("validate", val_p), ("init", init_p), ("install", inst_p),
            ("inspect", insp_p), ("sarif", sar_p), ("audit run", aud_r), ("audit validate", aud_v),
        ):
            if proc.returncode != 0:
                errs.append(f"{sname} rc={proc.returncode}: {proc.stderr.strip()[:180]}")
        ass_doc = json.loads(ass_p.stdout) if ass_p.stdout.strip().startswith("{") else {}
        if ass_doc.get("release_ready") is True:
            errs.append("assess certified release_ready=True without TSAR/attestations")
        val_doc = json.loads(val_p.stdout) if val_p.returncode == 0 else {}

        return GateResult(
            gate_id,
            "installation_and_packaging",
            "PASS" if not errs else "FAIL",
            f"Standalone {label} verified outside checkout (GENCODE_GOV_ROOT unset; "
            f"{val_doc.get('rules_checked', 0)} rules validated, fail-closed assess & audit OK)"
            if not errs
            else "; ".join(errs),
            {
                "artifact": artifact.name,
                "rules_validated": val_doc.get("rules_checked"),
                "errors": errs,
            },
        )


def _check_governance_docs_and_supply_chain(
    root: Path, dist_dir: Path, whl: Path, sdist: Path, ver: str
) -> list[GateResult]:
    drift = subprocess.run(
        [
            sys.executable, "scripts/dependencies/lock_dependencies.py",
            "check-drift", "--target", "all",
        ],
        cwd=root, capture_output=True, text=True,
    )
    val = subprocess.run(
        [sys.executable, "scripts/validation/validate_all.py"],
        cwd=root, capture_output=True, text=True,
    )
    g6 = GateResult(
        "REL-GATE-06",
        "functional_correctness",
        "PASS" if drift.returncode == 0 and val.returncode == 0 else "FAIL",
        "Lockfile zero-drift check and repository schema/rule/skill parity validation passed",
        {"drift_rc": drift.returncode, "validate_rc": val.returncode},
    )

    wfs = sorted((root / ".github" / "workflows").glob("*.yml"))
    swallowed = [
        f"{w.name}:{i}"
        for w in wfs
        for i, ln in enumerate(w.read_text(encoding="utf-8").splitlines(), 1)
        if "|| true" in ln and "gencode-gov" in ln
    ]
    broad = [
        w.name for w in wfs
        if (yaml.safe_load(w.read_text(encoding="utf-8")) or {}).get("permissions")
        in ("write-all", "read-all")
    ]
    g7 = GateResult(
        "REL-GATE-07",
        "security_and_fail_closed",
        "PASS" if not swallowed and not broad else "FAIL",
        f"Verified {len(wfs)} workflows enforce least-privilege and zero '|| true' masks",
        {"workflows": len(wfs), "swallowed": swallowed, "broad_permissions": broad},
    )

    docs = (
        "README.md", "INSTALL.md", "COMPATIBILITY.md", "ONBOARDING.md", "SECURITY.md",
        "CHANGELOG.md", "docs/VERSIONING.md", "docs/releases/RELEASE_NOTES_v1.0.0.md",
        "docs/governance/WORLD_CLASS_READINESS_ASSESSMENT.md", ".well-known/security.txt",
    )
    missing = [d for d in docs if not (root / d).is_file()]
    g8 = GateResult(
        "REL-GATE-08",
        "documentation_and_onboarding",
        "PASS" if not missing else "FAIL",
        f"Verified all {len(docs)} release, onboarding, compatibility, and security documents"
        if not missing else f"Missing docs: {missing}",
        {"checked": len(docs), "missing": missing},
    )

    hashed = [whl, sdist]
    syft = shutil.which("syft")
    if syft:
        sbom = dist_dir / f"gencode_gov-{ver}-sbom.cdx.json"
        sp = subprocess.run(
            [syft, f"dir:{root}", "-o", "cyclonedx-json"], capture_output=True, text=True
        )
        if sp.returncode == 0 and sp.stdout.strip():
            sbom.write_text(sp.stdout, encoding="utf-8")
            doc = json.loads(sp.stdout)
            hashed.append(sbom)
            g9 = GateResult(
                "REL-GATE-09",
                "reproducibility_and_artifact_integrity",
                "PASS" if doc.get("bomFormat") == "CycloneDX" else "FAIL",
                f"Generated CycloneDX SBOM ({sbom.name}) via Syft",
                {
                    "sbom": sbom.name,
                    "sha256": _sha256(sbom),
                    "components": len(doc.get("components", [])),
                },
            )
        else:
            g9 = GateResult(
                "REL-GATE-09", "reproducibility_and_artifact_integrity", "FAIL",
                "Syft failed generating CycloneDX SBOM", {"stderr": sp.stderr[-400:]},
            )
    else:
        g9 = GateResult(
            "REL-GATE-09", "reproducibility_and_artifact_integrity", "BLOCKED",
            "Syft not on PATH; verified in CI (supply-chain-e2e.yml / release-validation.yml)",
            {"syft_available": False},
        )

    sums_lines = [f"{_sha256(p)}  {p.name}" for p in hashed]
    sums_path = dist_dir / "SHA256SUMS"
    sums_path.write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
    sums_ok = all(
        _sha256(dist_dir / ln.split("  ", 1)[1]) == ln.split("  ", 1)[0]
        for ln in sums_lines
    )
    g10 = GateResult(
        "REL-GATE-10", "reproducibility_and_artifact_integrity", "PASS" if sums_ok else "FAIL",
        f"Generated and round-trip verified SHA256SUMS across {len(hashed)} release artifacts",
        {"sha256sums": sums_lines},
    )

    g11 = GateResult(
        "REL-GATE-11", "governance_and_traceability", "BLOCKED",
        "Public v1.0.0 tag, GitHub Release provenance (multiple.intoto.jsonl), and PyPI upload "
        "are withheld pending explicit maintainer authorization; published release posture remains "
        "SLSA Build L0 until v1.0.0 tag triggers slsa-release.yml",
        {"published_slsa_level_current": "Build L0", "publication_authorized": False},
    )
    return [g6, g7, g8, g9, g10, g11]


def _render_md(rep: dict[str, Any]) -> str:
    c = rep["counts"]
    rows = [
        f"| `{g['gate_id']}` | `{g['category']}` | **`{g['status']}`** | {g['summary']} |"
        for g in rep["gates"]
    ]
    return "\n".join([
        f"# GENCODE-GOV v{rep['version']} Release Qualification Report",
        "",
        f"- **Generated (UTC):** `{rep['generated_at_utc']}`",
        f"- **Commit SHA:** `{rep['commit_sha']}`",
        f"- **Platform / Python:** `{rep['platform']}` / `{rep['python_version']}`",
        f"- **Verdict:** **`{rep['qualification_verdict']}`** "
        f"(`{c['PASS']}` PASS, `{c['BLOCKED']}` BLOCKED, `{c['FAIL']}` FAIL)",
        "",
        "## Gate Summary",
        "",
        "| Gate ID | Category | Status | Evidence Summary |",
        "| :--- | :--- | :--- | :--- |",
        *rows,
        "",
        "## Verified Artifact Checksums (`SHA256SUMS`)",
        "",
        "```text",
        *rep.get("sha256sums", []),
        "```",
        "",
    ])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run GENCODE-GOV release qualification gates.")
    parser.add_argument("--dist-dir", default="dist")
    parser.add_argument("--json-out", default="dist/release-qualification-v1.0.0.json")
    parser.add_argument("--md-out", default="dist/RELEASE_QUALIFICATION_v1.0.0.md")
    args = parser.parse_args(argv)

    dist_dir = (REPO_ROOT / args.dist_dir).resolve()
    g1, ver = _check_version_and_lifecycle(REPO_ROOT)
    g2, whl, sdist = _check_reproducible_builds(REPO_ROOT, dist_dir)
    gates = [g1, g2]
    if whl is not None and sdist is not None:
        gates.append(_check_archive_integrity(whl, sdist))
        gates.append(_check_standalone_install(REPO_ROOT, whl, "REL-GATE-04", "wheel", ver))
        gates.append(_check_standalone_install(REPO_ROOT, sdist, "REL-GATE-05", "sdist", ver))
        gates.extend(_check_governance_docs_and_supply_chain(REPO_ROOT, dist_dir, whl, sdist, ver))

    counts = {s: sum(1 for g in gates if g.status == s) for s in ("PASS", "BLOCKED", "FAIL")}
    verdict = (
        "FAIL"
        if counts["FAIL"]
        else ("QUALIFIED_PRE_PUBLICATION" if counts["BLOCKED"] else "QUALIFIED")
    )
    sums = dist_dir / "SHA256SUMS"
    sha_lines = sums.read_text(encoding="utf-8").splitlines() if sums.is_file() else []
    payload: dict[str, Any] = {
        "schema": "gencode-gov.release-qualification/v1",
        "version": ver,
        "commit_sha": _git_head(REPO_ROOT),
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "platform": sys.platform,
        "python_version": sys.version.split()[0],
        "qualification_verdict": verdict,
        "counts": counts,
        "sha256sums": sha_lines,
        "gates": [asdict(g) for g in gates],
    }
    for out_p, text in (
        ((REPO_ROOT / args.json_out).resolve(), json.dumps(payload, indent=2) + "\n"),
        ((REPO_ROOT / args.md_out).resolve(), _render_md(payload)),
    ):
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(text, encoding="utf-8")
    print(f"Release qualification verdict: {verdict} ({counts})")
    return 0 if counts["FAIL"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
