"""Deterministic PEP 517 build backend for GENCODE-GOV.

Wraps ``setuptools.build_meta`` so built wheels bundle the normative
repository catalog (``manifest/``, ``rules/``, ``schemas/``, ``system/``,
``languages/``, ``projects/``, ``VERSION``, ``README.md``, ``AGENTS.md``)
under ``gencode_gov/resources/catalog/`` without duplicating source files
in the Git tree, while normalizing archive timestamps, permissions, and
member ordering under ``SOURCE_DATE_EPOCH`` for bit-for-bit reproducible
sdist and wheel artifacts.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import os
import tarfile
import time
import zipfile
from pathlib import Path
from typing import Any

from setuptools import build_meta as _orig

DEFAULT_SOURCE_DATE_EPOCH = "1764979200"
_CATALOG_DIRS = ("manifest", "rules", "schemas", "system", "languages", "projects")
_CATALOG_FILES = ("VERSION", "README.md", "AGENTS.md")
_SKIP_PARTS = {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
_SKIP_SUFFIXES = {".pyc", ".pyo", ".pyd"}

get_requires_for_build_wheel = _orig.get_requires_for_build_wheel
get_requires_for_build_sdist = _orig.get_requires_for_build_sdist
get_requires_for_build_editable = _orig.get_requires_for_build_editable
prepare_metadata_for_build_wheel = _orig.prepare_metadata_for_build_wheel
prepare_metadata_for_build_editable = _orig.prepare_metadata_for_build_editable
build_editable = _orig.build_editable


def _epoch() -> int:
    raw = os.environ.setdefault("SOURCE_DATE_EPOCH", DEFAULT_SOURCE_DATE_EPOCH)
    try:
        return max(int(raw), 315532800)
    except ValueError:
        return int(DEFAULT_SOURCE_DATE_EPOCH)


def _iter_catalog_entries(root: Path) -> list[tuple[str, bytes]]:
    entries: list[tuple[str, bytes]] = []
    for fname in _CATALOG_FILES:
        fpath = root / fname
        if fpath.is_file():
            entries.append((f"gencode_gov/resources/catalog/{fname}", fpath.read_bytes()))
    for dname in _CATALOG_DIRS:
        dpath = root / dname
        if not dpath.is_dir():
            continue
        for item in sorted(dpath.rglob("*")):
            if not item.is_file() or item.is_symlink():
                continue
            rel = item.relative_to(root)
            if any(part in _SKIP_PARTS for part in rel.parts):
                continue
            if item.suffix in _SKIP_SUFFIXES or item.name == ".DS_Store":
                continue
            entries.append(
                (f"gencode_gov/resources/catalog/{rel.as_posix()}", item.read_bytes())
            )
    return entries


def _record_digest(payload: bytes) -> str:
    digest = hashlib.sha256(payload).digest()
    encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"sha256={encoded}"


def _rewrite_deterministic_wheel(wheel_path: Path, root: Path, epoch: int) -> None:
    dt = time.gmtime(epoch)[:6]
    file_map: dict[str, bytes] = {}
    record_arcname: str | None = None

    with zipfile.ZipFile(wheel_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            if info.filename.endswith(".dist-info/RECORD"):
                record_arcname = info.filename
                continue
            file_map[info.filename] = zf.read(info.filename)

    if record_arcname is None:
        raise RuntimeError(f"Wheel missing .dist-info/RECORD: {wheel_path}")

    for arcname, content in _iter_catalog_entries(root):
        file_map[arcname] = content

    ordered_names = sorted(file_map)
    record_lines = [
        f"{name},{_record_digest(file_map[name])},{len(file_map[name])}"
        for name in ordered_names
    ]
    record_lines.append(f"{record_arcname},,")
    record_bytes = ("\n".join(record_lines) + "\n").encode("utf-8")

    tmp_wheel = wheel_path.with_suffix(".whl.tmp")
    with zipfile.ZipFile(tmp_wheel, "w") as out_zf:
        for name in [*ordered_names, record_arcname]:
            payload = record_bytes if name == record_arcname else file_map[name]
            zinfo = zipfile.ZipInfo(filename=name, date_time=dt)
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.create_system = 3
            zinfo.external_attr = 0o100644 << 16
            out_zf.writestr(zinfo, payload)
    tmp_wheel.replace(wheel_path)


def _rewrite_deterministic_sdist(sdist_path: Path, epoch: int) -> None:
    members: list[tuple[tarfile.TarInfo, bytes | None]] = []
    with tarfile.open(sdist_path, "r:gz") as tf:
        for member in tf.getmembers():
            extracted = tf.extractfile(member) if member.isfile() else None
            payload = extracted.read() if extracted is not None else None
            members.append((member, payload))

    members.sort(key=lambda pair: pair[0].name)
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.PAX_FORMAT) as out_tf:
        for orig, payload in members:
            info = tarfile.TarInfo(name=orig.name)
            info.type = orig.type
            info.mtime = epoch
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            if payload is not None:
                info.size = len(payload)
                info.mode = 0o644
                out_tf.addfile(info, io.BytesIO(payload))
            elif orig.isdir():
                info.size = 0
                info.mode = 0o755
                out_tf.addfile(info)

    tmp_sdist = sdist_path.with_suffix(".tar.gz.tmp")
    with tmp_sdist.open("wb") as raw_fh, gzip.GzipFile(
        filename="", mode="wb", fileobj=raw_fh, mtime=epoch
    ) as gz_fh:
        gz_fh.write(tar_buf.getvalue())
    tmp_sdist.replace(sdist_path)


def build_wheel(
    wheel_directory: str,
    config_settings: dict[str, Any] | None = None,
    metadata_directory: str | None = None,
) -> str:
    epoch = _epoch()
    wheel_name = _orig.build_wheel(wheel_directory, config_settings, metadata_directory)
    root = Path(__file__).resolve().parent
    _rewrite_deterministic_wheel(Path(wheel_directory) / wheel_name, root, epoch)
    return wheel_name


def build_sdist(
    sdist_directory: str,
    config_settings: dict[str, Any] | None = None,
) -> str:
    epoch = _epoch()
    sdist_name = _orig.build_sdist(sdist_directory, config_settings)
    _rewrite_deterministic_sdist(Path(sdist_directory) / sdist_name, epoch)
    return sdist_name
