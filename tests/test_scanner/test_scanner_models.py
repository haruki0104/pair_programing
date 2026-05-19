from pathlib import Path

from pair_agent.scanner.models import (
    ALL_SOURCE_EXTENSIONS,
    C_SOURCE_EXTENSIONS,
    CPP_SOURCE_EXTENSIONS,
    BuildSystem,
    Language,
    ProjectInfo,
    SourceFile,
)


def test_source_file_defaults():
    sf = SourceFile(path=Path("/a/b.c"), language=Language.C)
    assert sf.lines == 0
    assert sf.includes == []
    assert sf.functions == []
    assert sf.hash == ""


def test_project_info_properties():
    files = [
        SourceFile(path=Path("/a.c"), language=Language.C, lines=10),
        SourceFile(path=Path("/b.cpp"), language=Language.CPP, lines=20),
        SourceFile(path=Path("/c.hpp"), language=Language.CPP, lines=30),
    ]
    info = ProjectInfo(
        root=Path("/"),
        name="test",
        build_system=BuildSystem.CMAKE,
        language=Language.BOTH,
        source_files=files,
        total_lines=60,
    )

    assert info.file_count == 3
    assert list(info.c_files) == [files[0]]
    assert list(info.cpp_files) == [files[1], files[2]]


def test_build_system_enum():
    assert BuildSystem.CMAKE.value == "cmake"
    assert BuildSystem.UNKNOWN.value == "unknown"


def test_language_enum():
    assert Language.C.value == "c"
    assert Language.CPP.value == "c++"
    assert Language.BOTH.value == "c/c++"


def test_source_extensions():
    assert ".c" in C_SOURCE_EXTENSIONS
    assert ".h" in C_SOURCE_EXTENSIONS
    assert ".cpp" in CPP_SOURCE_EXTENSIONS
    assert ".hpp" in CPP_SOURCE_EXTENSIONS
    assert ".cc" in CPP_SOURCE_EXTENSIONS
    assert ALL_SOURCE_EXTENSIONS == C_SOURCE_EXTENSIONS | CPP_SOURCE_EXTENSIONS


def test_build_system_markers():
    from pair_agent.scanner.models import BUILD_SYSTEM_MARKERS

    assert "CMakeLists.txt" in BUILD_SYSTEM_MARKERS[BuildSystem.CMAKE]
    assert "Makefile" in BUILD_SYSTEM_MARKERS[BuildSystem.MAKE]
    assert "meson.build" in BUILD_SYSTEM_MARKERS[BuildSystem.MESON]
