from __future__ import annotations

import hashlib
from pathlib import Path

from pair_agent.scanner.models import (
    ALL_SOURCE_EXTENSIONS,
    BUILD_SYSTEM_MARKERS,
    C_SOURCE_EXTENSIONS,
    CPP_SOURCE_EXTENSIONS,
    BuildSystem,
    Language,
    ProjectInfo,
    SourceFile,
)

IGNORED_DIRS = {
    ".git", ".svn", ".hg", ".bzr",
    "build", "cmake-build-debug", "cmake-build-release",
    ".deps", "node_modules", ".cache",
    "__pycache__", ".pytest_cache", ".mypy_cache",
    "venv", ".venv", ".env",
}


def _detect_build_system(root: Path) -> BuildSystem:
    for bs, markers in BUILD_SYSTEM_MARKERS.items():
        for marker in markers:
            if "*" in marker:
                if list(root.glob(marker)):
                    return bs
            elif (root / marker).exists():
                return bs
    return BuildSystem.UNKNOWN


def _detect_language(source_files: list[SourceFile]) -> Language:
    has_c = any(f.language == Language.C for f in source_files)
    has_cpp = any(f.language == Language.CPP for f in source_files)
    if has_c and has_cpp:
        return Language.BOTH
    if has_cpp:
        return Language.CPP
    return Language.C


def _get_file_language(path: Path) -> Language | None:
    ext = path.suffix.lower()
    if ext in C_SOURCE_EXTENSIONS:
        return Language.C
    if ext in CPP_SOURCE_EXTENSIONS:
        return Language.CPP
    return None


def _count_lines(path: Path) -> int:
    try:
        with open(path, "rb") as f:
            return sum(1 for _ in f)
    except OSError:
        return 0


def _file_hash(path: Path) -> str:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()[:16]
    except OSError:
        return ""


def _extract_includes(path: Path) -> list[str]:
    includes: list[str] = []
    try:
        with open(path, "r", errors="ignore") as f:
            for line in f:
                stripped = line.strip()
                if stripped.startswith("#include"):
                    parts = stripped.split()
                    if len(parts) >= 2:
                        includes.append(parts[1])
    except OSError:
        pass
    return includes


def _detect_include_dirs(root: Path, source_files: list[SourceFile]) -> list[Path]:
    dirs: list[Path] = []

    candidates = {
        root / "include",
        root / "includes",
        root / "src",
        root / "lib",
        root / "source",
        root,
    }

    for d in candidates:
        if d.is_dir():
            dirs.append(d.resolve())

    for sf in source_files:
        parent = sf.path.parent
        if parent not in dirs:
            dirs.append(parent.resolve())

    seen: set[Path] = set()
    unique: list[Path] = []
    for d in dirs:
        r = d.resolve()
        if r not in seen:
            seen.add(r)
            unique.append(r)
    return unique


def scan_project(root: Path, max_depth: int = 10) -> ProjectInfo:
    root = root.resolve()
    name = root.name

    source_files: list[SourceFile] = []

    for entry in root.rglob("*"):
        if max_depth and len(entry.relative_to(root).parents) > max_depth:
            continue
        if any(ignored in entry.parts for ignored in IGNORED_DIRS):
            continue
        if entry.is_file() and entry.suffix.lower() in ALL_SOURCE_EXTENSIONS:
            lang = _get_file_language(entry)
            if lang is None:
                continue
            source_files.append(
                SourceFile(
                    path=entry,
                    language=lang,
                    lines=_count_lines(entry),
                    includes=_extract_includes(entry),
                    hash=_file_hash(entry),
                )
            )

    source_files.sort(key=lambda f: f.path)
    total_lines = sum(f.lines for f in source_files)
    build_system = _detect_build_system(root)
    language = _detect_language(source_files)
    include_dirs = _detect_include_dirs(root, source_files)

    return ProjectInfo(
        root=root,
        name=name,
        build_system=build_system,
        language=language,
        source_files=source_files,
        total_lines=total_lines,
        include_dirs=include_dirs,
    )
