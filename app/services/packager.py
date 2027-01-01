"""Windows-safe .tar.gz packager: respects .deployignore, converts CRLF->LF, sets POSIX modes."""

from __future__ import annotations

import fnmatch
import io
import os
import tarfile
from dataclasses import dataclass
from pathlib import Path

from app.core.constants import (
    ARCHIVE_GZIP_COMPRESS_LEVEL,
    DEFAULT_IGNORE_PATTERNS,
    DEPLOYIGNORE_FILENAME,
    EXEC_SCRIPT_EXTENSIONS,
    POSIX_DIR_MODE,
    POSIX_EXEC_MODE,
    POSIX_FILE_MODE,
    TEXT_LF_EXTENSIONS,
    TEXT_LF_FILENAMES,
)


@dataclass
class PackageResult:
    """Metadata produced after building a deployment archive."""

    archive_path: Path
    file_count: int
    skipped_count: int
    size_bytes: int


def _load_ignore_patterns(root: Path) -> list[str]:
    patterns = list(DEFAULT_IGNORE_PATTERNS)
    ignore_file = root / DEPLOYIGNORE_FILENAME
    if ignore_file.is_file():
        for raw_line in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            patterns.append(line.rstrip("/"))
    return patterns


def _matches_pattern(rel_posix: str, filename: str, parts: list[str], raw_pattern: str) -> bool:
    clean = raw_pattern.lstrip("/")
    if fnmatch.fnmatch(rel_posix, clean) or fnmatch.fnmatch(filename, clean):
        return True
    if clean.endswith("/**"):
        prefix = clean[:-3]
        if rel_posix == prefix or rel_posix.startswith(prefix + "/"):
            return True
    # Match directory name at any depth when pattern has no slash.
    if "/" not in clean and clean in parts[:-1]:
        return True
    return False


def _is_ignored(rel_posix: str, patterns: list[str]) -> bool:
    parts = rel_posix.split("/")
    filename = parts[-1]
    ignored = False
    for pattern in patterns:
        if pattern.startswith("!"):
            neg_pattern = pattern[1:].strip()
            if neg_pattern and _matches_pattern(rel_posix, filename, parts, neg_pattern):
                ignored = False
        elif _matches_pattern(rel_posix, filename, parts, pattern):
            ignored = True
    return ignored


def _has_shebang(content: bytes) -> bool:
    return content.startswith(b"#!")


def _should_normalize_lf(path: Path, raw_bytes: bytes) -> bool:
    if b"\x00" in raw_bytes[:1024]:
        return False
    if path.name in TEXT_LF_FILENAMES:
        return True
    if path.suffix.lower() in TEXT_LF_EXTENSIONS:
        return True
    return _has_shebang(raw_bytes)


def _compute_posix_mode(path: Path, raw_bytes: bytes) -> int:
    if path.suffix.lower() in EXEC_SCRIPT_EXTENSIONS or _has_shebang(raw_bytes):
        return POSIX_EXEC_MODE
    return POSIX_FILE_MODE


def create_project_archive(source_dir: str, output_path: Path) -> PackageResult:
    """Package source_dir into a Linux-ready .tar.gz archive."""
    root = Path(source_dir).expanduser().resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Source directory not found: {source_dir}")

    patterns = _load_ignore_patterns(root)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    file_count = 0
    skipped_count = 0

    with tarfile.open(
        output_path,
        mode="w:gz",
        compresslevel=ARCHIVE_GZIP_COMPRESS_LEVEL,
        format=tarfile.PAX_FORMAT,
    ) as tar:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            current_dir = Path(dirpath)
            rel_dir = current_dir.relative_to(root).as_posix()

            # Prune ignored directories in-place to avoid walking node_modules/.git.
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                child = current_dir / dname
                rel_child = child.relative_to(root).as_posix()
                if child.is_symlink() and not child.exists():
                    skipped_count += 1
                    continue
                if _is_ignored(rel_child, patterns) or _is_ignored(rel_child + "/", patterns):
                    skipped_count += 1
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            if rel_dir != ".":
                d_info = tarfile.TarInfo(name=rel_dir)
                d_info.type = tarfile.DIRTYPE
                d_info.mode = POSIX_DIR_MODE
                d_info.uid = 0
                d_info.gid = 0
                tar.addfile(d_info)

            for fname in sorted(filenames):
                file_path = current_dir / fname
                rel_posix = file_path.relative_to(root).as_posix()

                # Skip symlinks pointing to missing targets or escaping the project root.
                resolved_file = file_path.resolve()
                if file_path.is_symlink():
                    if not file_path.exists() or root not in resolved_file.parents:
                        skipped_count += 1
                        continue
                if resolved_file == output_path.resolve():
                    skipped_count += 1
                    continue
                if _is_ignored(rel_posix, patterns):
                    skipped_count += 1
                    continue

                needs_text_check = (
                    file_path.name in TEXT_LF_FILENAMES
                    or file_path.suffix.lower() in TEXT_LF_EXTENSIONS
                )
                stat_info = file_path.stat()
                if not needs_text_check and stat_info.st_size > 1_048_576:
                    # Stream large non-script assets directly without buffering full bytes in RAM.
                    with file_path.open("rb") as fh:
                        head = fh.read(2)
                        fh.seek(0)
                        t_info = tarfile.TarInfo(name=rel_posix)
                        t_info.size = stat_info.st_size
                        t_info.mode = _compute_posix_mode(file_path, head)
                        t_info.mtime = int(stat_info.st_mtime)
                        t_info.uid = 0
                        t_info.gid = 0
                        tar.addfile(t_info, fh)
                else:
                    raw_bytes = file_path.read_bytes()
                    if _should_normalize_lf(file_path, raw_bytes):
                        raw_bytes = raw_bytes.replace(b"\r\n", b"\n").replace(b"\r", b"\n")

                    t_info = tarfile.TarInfo(name=rel_posix)
                    t_info.size = len(raw_bytes)
                    t_info.mode = _compute_posix_mode(file_path, raw_bytes)
                    t_info.mtime = int(stat_info.st_mtime)
                    t_info.uid = 0
                    t_info.gid = 0
                    tar.addfile(t_info, io.BytesIO(raw_bytes))
                file_count += 1

    size_bytes = output_path.stat().st_size
    return PackageResult(
        archive_path=output_path,
        file_count=file_count,
        skipped_count=skipped_count,
        size_bytes=size_bytes,
    )
