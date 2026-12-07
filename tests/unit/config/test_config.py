"""Tests for gencode_gov.config."""

from __future__ import annotations

import argparse
from pathlib import Path

import pytest

from gencode_gov.config import Manifest, find_repo_root, get_manifest, load_manifest
from gencode_gov.core.errors import ManifestError

REPO_ROOT = Path(__file__).resolve().parents[3]


def test_find_repo_root_from_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("GENCODE_GOV_ROOT", str(tmp_path))
    (tmp_path / "manifest").mkdir()
    (tmp_path / "manifest" / "index.yaml").write_text("x: 1\\n", encoding="utf-8")
    assert find_repo_root() == tmp_path


def test_find_repo_root_from_file() -> None:
    root = find_repo_root()
    assert (root / "manifest" / "index.yaml").is_file()


def test_load_manifest_returns_all_sections() -> None:
    manifest = load_manifest()
    assert isinstance(manifest, Manifest)
    assert manifest.name == "GENCODE-GOV"
    assert manifest.identifier == "gencode-gov"
    assert manifest.version == "1.0.0"


def test_manifest_has_three_products() -> None:
    products = load_manifest().products["products"]
    assert len(products) == 3
    assert {item["id"] for item in products} == {
        "gencode-gov-core",
        "gencode-gov-agent-governance",
        "gencode-gov-assurance",
    }


def test_manifest_has_eight_models() -> None:
    assert len(load_manifest().integrations["integrations"]["models"]) == 8


def test_manifest_has_nine_languages() -> None:
    assert len(load_manifest().languages["supported"]) == 9


def test_manifest_has_tsar_security_authority() -> None:
    security = load_manifest().integrations["integrations"]["security"]
    assert len(security) == 1
    assert security[0]["id"] == "tsar"


def test_manifest_founding_decisions() -> None:
    decisions = load_manifest().system["founding_decisions"]
    assert decisions["relation_to_tsar"] == "separate"
    assert decisions["scope"] == "universal"
    assert decisions["engine"] == "hybrid"
    assert decisions["repository_language"] == "english-only"
    assert decisions["ai_provider_required_for_core"] is False


def test_manifest_to_dict() -> None:
    assert set(load_manifest().to_dict()) == {
        "index",
        "system",
        "products",
        "integrations",
        "languages",
        "standards",
        "compatibility",
    }


def test_load_manifest_missing_directory(tmp_path: Path) -> None:
    with pytest.raises(ManifestError, match="missing"):
        load_manifest(tmp_path / "nope")


def test_get_manifest_is_cached() -> None:
    assert get_manifest() is get_manifest()


def test_bundled_wheel_catalog_resolution_across_modules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import gencode_gov.cli as cli_mod
    import gencode_gov.config as cfg_mod
    import gencode_gov.security_audit.validators as val_mod
    import gencode_gov.verification.runners.polyglot_quality_runner as poly_mod

    monkeypatch.delenv("GENCODE_GOV_ROOT", raising=False)
    fake_pkg = tmp_path / "site_packages" / "gencode_gov"
    cat = fake_pkg / "resources" / "catalog"
    (cat / "manifest").mkdir(parents=True)
    (cat / "manifest" / "index.yaml").write_text("manifest_version: '1.0.0'\n", encoding="utf-8")
    (cat / "schemas").mkdir()
    (cat / "rules").mkdir()
    (cat / "languages").mkdir()
    (cat / "languages" / "registry.yaml").write_text("languages: []\n", encoding="utf-8")

    monkeypatch.setattr(cfg_mod, "__file__", str(fake_pkg / "config.py"))
    assert cfg_mod.find_repo_root() == cat.resolve()

    monkeypatch.setattr(cli_mod, "__file__", str(fake_pkg / "cli.py"))
    assert cli_mod._repo_root() == cat.resolve()
    monkeypatch.setenv("GENCODE_GOV_ROOT", str(cat))
    assert cli_mod._repo_root() == cat.resolve()
    monkeypatch.delenv("GENCODE_GOV_ROOT", raising=False)

    work_cwd = tmp_path / "outside_cwd"
    work_cwd.mkdir()
    monkeypatch.chdir(work_cwd)
    called_targets: list[Path] = []
    monkeypatch.setattr(
        "gencode_gov.validation.run_cli_validate",
        lambda root, as_json=False: called_targets.append(root) or 0,
    )
    assert cli_mod.cmd_validate(argparse.Namespace(json=True, root=None)) == 0
    assert called_targets == [cat.resolve()]

    (cat / "manifest" / "index.yaml").unlink()
    assert cli_mod._repo_root() == fake_pkg.resolve().parents[1]

    monkeypatch.setattr(val_mod, "__file__", str(fake_pkg / "security_audit" / "validators.py"))
    assert val_mod._schemas_dir() == (cat / "schemas").resolve()
    (cat / "schemas").rmdir()
    assert val_mod._schemas_dir() == (fake_pkg / "security_audit" / "schemas").resolve()

    monkeypatch.setattr(
        poly_mod,
        "__file__",
        str(fake_pkg / "verification" / "runners" / "polyglot_quality_runner.py"),
    )
    assert poly_mod._repo_for_profiles() == cat.resolve()
    (cat / "languages" / "registry.yaml").unlink()
    assert poly_mod._repo_for_profiles() is None
