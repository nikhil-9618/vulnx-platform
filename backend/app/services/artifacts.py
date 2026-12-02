"""Secure artifact ingestion for SAST, SCA and mobile analysis.

Files are streamed to disk with a hard size cap, extension/magic validation,
SHA-256 checksums, optional antivirus inspection and safe archive extraction
(no traversal, no symlinks). Uploaded binaries are never executed.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

from fastapi import UploadFile

from app.core.config import settings
from app.core.errors import ApiError
from app.core.constants import AssetType

MAX_UPLOAD_BYTES = 100 * 1024 * 1024
MAX_EXTRACTED_BYTES = 250 * 1024 * 1024
MAX_FILES = 8000

ALLOWED = {
    AssetType.REPOSITORY.value: {".zip", ".tar", ".gz", ".tgz"},
    AssetType.ANDROID.value: {".apk", ".aab"},
    AssetType.IOS.value: {".ipa"},
    AssetType.CONTAINER.value: {".tar", ".gz", ".tgz"},
}


class ArtifactError(ApiError):
    def __init__(self, message: str, code: str = "invalid_artifact") -> None:
        super().__init__(422, code, message)


def _magic_ok(path: Path, suffix: str) -> bool:
    with path.open("rb") as handle:
        head = handle.read(512)
    if suffix in {".apk", ".aab", ".ipa", ".zip"}:
        return head[:2] == b"PK"
    if suffix in {".gz", ".tgz"}:
        return head[:2] == b"\x1f\x8b"
    if suffix == ".tar":
        return head[257:262] == b"ustar"
    return False


def _av_scan(path: Path) -> dict:
    scanner = shutil.which("clamdscan") or shutil.which("clamscan")
    if not scanner:
        return {"status": "not_run", "detail": "no antivirus engine on this worker"}
    try:
        result = subprocess.run([scanner, "--no-summary", str(path)], capture_output=True, timeout=90, check=False)
    except subprocess.TimeoutExpired:
        return {"status": "timeout"}
    return {"status": "clean" if result.returncode == 0 else "rejected", "exit": result.returncode}


def _safe_extract(path: Path, destination: Path) -> int:
    destination.mkdir(parents=True, exist_ok=True)
    total = 0
    count = 0
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            for member in archive.infolist():
                count += 1
                if count > MAX_FILES:
                    raise ArtifactError("Archive contains too many files", "archive_too_large")
                name = member.filename
                target = (destination / name).resolve()
                if not str(target).startswith(str(destination.resolve())) or name.startswith("/") or ".." in Path(name).parts:
                    raise ArtifactError("Archive contains an unsafe path", "archive_traversal")
                if member.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                total += member.file_size
                if total > MAX_EXTRACTED_BYTES:
                    raise ArtifactError("Extracted archive exceeds the size limit", "archive_too_large")
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(member) as source, target.open("wb") as sink:
                    shutil.copyfileobj(source, sink, 1024 * 1024)
    else:
        mode = "r:gz" if path.suffix in {".gz", ".tgz"} else "r:"
        with tarfile.open(path, mode) as archive:
            for member in archive:
                count += 1
                if count > MAX_FILES:
                    raise ArtifactError("Archive contains too many files", "archive_too_large")
                if member.issym() or member.islnk() or not (member.isfile() or member.isdir()):
                    continue
                target = (destination / member.name).resolve()
                if not str(target).startswith(str(destination.resolve())) or member.name.startswith("/") or ".." in Path(member.name).parts:
                    raise ArtifactError("Archive contains an unsafe path", "archive_traversal")
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                total += member.size
                if total > MAX_EXTRACTED_BYTES:
                    raise ArtifactError("Extracted archive exceeds the size limit", "archive_too_large")
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    continue
                with source, target.open("wb") as sink:
                    shutil.copyfileobj(source, sink, 1024 * 1024)
    return count


async def store_artifact(asset_id: str, organization_id: str, asset_type: str, upload: UploadFile) -> dict:
    suffix = Path(upload.filename or "").suffix.lower()
    if asset_type not in ALLOWED:
        raise ArtifactError("This asset type does not accept uploaded artifacts")
    if suffix not in ALLOWED[asset_type]:
        allowed = ", ".join(sorted(ALLOWED[asset_type]))
        raise ArtifactError(f"Unsupported file type for this asset; expected {allowed}")

    root = settings.storage_path / "artifacts" / organization_id / asset_id
    root.mkdir(parents=True, exist_ok=True)
    temp_dir = Path(tempfile.mkdtemp(prefix="upload-", dir=str(root)))
    temp_path = temp_dir / f"payload{suffix}"
    digest = hashlib.sha256()
    size = 0
    try:
        with temp_path.open("wb") as sink:
            while chunk := await upload.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES:
                    raise ArtifactError("Upload exceeds the 100 MB limit", "artifact_too_large")
                digest.update(chunk)
                sink.write(chunk)
        if size == 0:
            raise ArtifactError("Uploaded file is empty")
        if not _magic_ok(temp_path, suffix):
            raise ArtifactError("File content does not match its extension")
        av = _av_scan(temp_path)
        if av.get("status") == "rejected":
            raise ArtifactError("The file was rejected by antivirus scanning", "malware_detected")

        final = root / f"artifact{suffix}"
        if final.exists():
            final.unlink()
        shutil.move(str(temp_path), final)
        local_path = final
        extracted_files = 0
        if asset_type == AssetType.REPOSITORY.value:
            source_dir = root / "source"
            if source_dir.exists():
                shutil.rmtree(source_dir, ignore_errors=True)
            extracted_files = _safe_extract(final, source_dir)
            local_path = source_dir
        return {
            "filename": upload.filename,
            "content_type": upload.content_type,
            "size_bytes": size,
            "sha256": digest.hexdigest(),
            "stored_path": str(local_path),
            "local_path": str(local_path),
            "storage_key": str(local_path.relative_to(settings.storage_path)),
            "antivirus": av,
            "extracted_files": extracted_files,
            "note": "Artifacts are stored isolated per organization and are never executed by VulnX.",
        }
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def delete_artifact(metadata: dict) -> bool:
    raw = metadata.get("stored_path")
    if not raw:
        return False
    path = Path(raw).resolve()
    if not str(path).startswith(str(settings.storage_path.resolve())):
        return False
    if path.is_dir():
        shutil.rmtree(path, ignore_errors=True)
    elif path.exists():
        os.remove(path)
    return True
