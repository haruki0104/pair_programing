from __future__ import annotations

from pathlib import Path

from pair_agent.scanner.models import ProjectInfo


MAX_CONTEXT_CHARS = 24000
MAX_FILE_CHARS = 4000


def _estimate_chars(text: str) -> int:
    return len(text)


def build_project_context(
    project: ProjectInfo,
    feature: str | None = None,
    changed_files: list[Path] | None = None,
) -> str:
    sections: list[str] = []
    budget = MAX_CONTEXT_CHARS

    header = f"Project: {project.name}\n"
    header += f"Build system: {project.build_system.value}\n"
    header += f"Language: {project.language.value}\n"
    header += f"Total files: {project.file_count}\n"
    header += f"Total lines: {project.total_lines:,}\n"
    if project.cpp_standard:
        header += f"C++ standard: {project.cpp_standard}\n"
    if project.c_standard:
        header += f"C standard: {project.c_standard}\n"
    if feature:
        header += f"Proposed feature: {feature}\n"
    sections.append(header)

    dir_structure = _build_directory_tree(project)
    sections.append("--- Directory Structure ---\n" + dir_structure)

    files_for_context = _select_files(project, changed_files)

    for sf in files_for_context:
        remaining = budget - sum(_estimate_chars(s) for s in sections)
        if remaining < 500:
            break

        try:
            content = sf.path.read_text(errors="replace")
            if len(content) > MAX_FILE_CHARS:
                content = content[:MAX_FILE_CHARS] + "\n... (truncated)"
            file_section = (
                f"--- {sf.path.relative_to(project.root)} ---\n"
                f"// Language: {sf.language.value}, Lines: {sf.lines}\n"
                f"{content}\n"
            )
            sections.append(file_section)
        except OSError:
            pass

    return "\n".join(sections)


def _build_directory_tree(project: ProjectInfo) -> str:
    root = project.root
    tree: list[str] = []
    prefix = ""

    BUILD_FILES = {"CMakeLists.txt", "Makefile", "meson.build", "BUILD", "SConstruct", "configure.ac"}
    try:
        for entry in sorted(root.rglob("*"), key=lambda p: str(p)):
            if entry.is_dir() or (entry.suffix not in {
                ".c", ".h", ".cpp", ".hpp", ".cc", ".hh", ".cxx", ".hxx",
            } and entry.name not in BUILD_FILES):
                if entry.is_dir() and not entry.name.startswith("."):
                    rel = entry.relative_to(root)
                    depth = len(rel.parts)
                    if depth <= 3:
                        tree.append(f"{'  ' * depth}{rel.name}/")
                continue
            if entry.is_file():
                rel = entry.relative_to(root)
                depth = len(rel.parts)
                tree.append(f"{'  ' * depth}{rel.name}")
    except OSError:
        pass

    return "\n".join(tree[:80])


def _select_files(
    project: ProjectInfo,
    changed_files: list[Path] | None = None,
) -> list:
    changed_set = {p.resolve() for p in (changed_files or [])}

    def priority(sf):
        if sf.path in changed_set:
            return 0
        name = sf.path.name.lower()
        if "main" in name:
            return 1
        if sf.path.suffix in (".h", ".hpp", ".hh"):
            return 2
        return 3

    selected = sorted(project.source_files, key=priority)

    result = []
    for sf in selected:
        result.append(sf)
        if len(result) >= 15:
            break

    return result
