from pathlib import Path

from pair_agent.scanner.project_scanner import (
    _detect_build_system,
    _file_hash,
    _get_file_language,
    scan_project,
)
from pair_agent.scanner.models import BuildSystem, Language


def test_detect_build_system_cmake(sample_project_root):
    assert _detect_build_system(sample_project_root) == BuildSystem.CMAKE


def test_detect_build_system_unknown(tmp_path):
    assert _detect_build_system(tmp_path) == BuildSystem.UNKNOWN


def test_get_file_language():
    assert _get_file_language(Path("a.c")) == Language.C
    assert _get_file_language(Path("a.h")) == Language.C
    assert _get_file_language(Path("a.cpp")) == Language.CPP
    assert _get_file_language(Path("a.hpp")) == Language.CPP
    assert _get_file_language(Path("a.cc")) == Language.CPP
    assert _get_file_language(Path("a.py")) is None


def test_file_hash(sample_cpp_file):
    h = _file_hash(sample_cpp_file)
    assert len(h) == 16
    assert all(c in "0123456789abcdef" for c in h)


def test_file_hash_nonexistent():
    assert _file_hash(Path("/nonexistent/file.cpp")) == ""


def test_scan_project_basic(sample_project_root):
    project = scan_project(sample_project_root)
    assert project.name == "sample_project"
    assert project.build_system == BuildSystem.CMAKE
    assert project.file_count == 3
    assert project.total_lines > 0


def test_scan_project_language(sample_project_root):
    project = scan_project(sample_project_root)
    assert project.language == Language.CPP


def test_scan_project_include_dirs(sample_project_root):
    project = scan_project(sample_project_root)
    assert len(project.include_dirs) >= 3
    paths = [str(p) for p in project.include_dirs]
    assert any("include" in p for p in paths)
    assert any("src" in p for p in paths)


def test_scan_project_ignores_git(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "main.c").write_text("int main() { return 0; }")
    project = scan_project(tmp_path)
    assert project.file_count == 1


def test_scan_project_empty_directory(tmp_path):
    project = scan_project(tmp_path)
    assert project.file_count == 0
    assert project.total_lines == 0
    assert project.build_system == BuildSystem.UNKNOWN
