from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Iterator


class BuildSystem(Enum):
    CMAKE = "cmake"
    MAKE = "make"
    MESON = "meson"
    BAZEL = "bazel"
    AUTOTOOLS = "autotools"
    SCONS = "scons"
    XCODE = "xcode"
    VISUAL_STUDIO = "visual_studio"
    UNKNOWN = "unknown"


class Language(Enum):
    C = "c"
    CPP = "c++"
    BOTH = "c/c++"


C_SOURCE_EXTENSIONS = {".c", ".h"}
CPP_SOURCE_EXTENSIONS = {".cpp", ".hpp", ".cc", ".hh", ".cxx", ".hxx", ".c++", ".h++"}
ALL_SOURCE_EXTENSIONS = C_SOURCE_EXTENSIONS | CPP_SOURCE_EXTENSIONS

BUILD_SYSTEM_MARKERS: dict[BuildSystem, list[str]] = {
    BuildSystem.CMAKE: ["CMakeLists.txt", "CMakeCache.txt"],
    BuildSystem.MAKE: ["Makefile", "makefile", "GNUmakefile"],
    BuildSystem.MESON: ["meson.build", "meson_options.txt"],
    BuildSystem.BAZEL: ["BUILD", "BUILD.bazel", "WORKSPACE", "WORKSPACE.bazel"],
    BuildSystem.AUTOTOOLS: ["configure.ac", "configure.in", "Makefile.am"],
    BuildSystem.SCONS: ["SConstruct", "SConscript"],
    BuildSystem.XCODE: ["*.xcodeproj"],
    BuildSystem.VISUAL_STUDIO: ["*.sln", "*.vcxproj"],
}


@dataclass
class SourceFile:
    path: Path
    language: Language
    lines: int = 0
    includes: list[str] = field(default_factory=list)
    functions: list[str] = field(default_factory=list)
    hash: str = ""


@dataclass
class ProjectInfo:
    root: Path
    name: str
    build_system: BuildSystem = BuildSystem.UNKNOWN
    language: Language = Language.BOTH
    c_standard: str = ""
    cpp_standard: str = ""
    source_files: list[SourceFile] = field(default_factory=list)
    total_lines: int = 0
    include_dirs: list[Path] = field(default_factory=list)
    subprojects: list[ProjectInfo] = field(default_factory=list)

    @property
    def c_files(self) -> Iterator[SourceFile]:
        return (f for f in self.source_files if f.language == Language.C)

    @property
    def cpp_files(self) -> Iterator[SourceFile]:
        return (f for f in self.source_files if f.language == Language.CPP)

    @property
    def file_count(self) -> int:
        return len(self.source_files)
