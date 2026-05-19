from pathlib import Path

from pair_agent.llm.context_builder import (
    _build_directory_tree,
    _select_files,
    build_project_context,
)
from pair_agent.scanner.models import Language, ProjectInfo, SourceFile


def test_build_directory_tree(sample_project_root):
    project = ProjectInfo(root=sample_project_root, name="sample", source_files=[])
    tree = _build_directory_tree(project)
    assert "CMakeLists.txt" in tree
    assert "src/" in tree
    assert "include/" in tree
    assert "main.cpp" in tree


def test_select_files_prefers_main():
    files = [
        SourceFile(path=Path("/a/util.cpp"), language=Language.CPP),
        SourceFile(path=Path("/a/main.cpp"), language=Language.CPP),
        SourceFile(path=Path("/a/header.h"), language=Language.C),
    ]
    project = ProjectInfo(root=Path("/a"), name="test", source_files=files)
    selected = _select_files(project)
    assert len(selected) == 3
    assert selected[0].path.name == "main.cpp"
    assert selected[1].path.name == "header.h"


def test_select_files_with_changed():
    files = [
        SourceFile(path=Path("/a/main.cpp"), language=Language.CPP),
        SourceFile(path=Path("/a/util.cpp"), language=Language.CPP),
    ]
    project = ProjectInfo(root=Path("/a"), name="test", source_files=files)
    selected = _select_files(project, changed_files=[Path("/a/util.cpp")])
    assert selected[0].path.name == "util.cpp"


def test_build_project_context_includes_feature(sample_project_root):
    from pair_agent.scanner.project_scanner import scan_project
    project = scan_project(sample_project_root)
    context = build_project_context(project, feature="Add TLS support")
    assert "TLS" in context
    assert "sample_project" in context
    assert "CMake" in context or "cmake" in context
