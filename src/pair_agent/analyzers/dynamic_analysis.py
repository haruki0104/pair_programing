from __future__ import annotations

import re
from pathlib import Path

from pair_agent.analyzers.base import Analyzer, _run_tool, _tool_output
from pair_agent.findings.models import Category, Finding, Location, Severity, Source
from pair_agent.scanner.models import ProjectInfo

VALGRIND_SUPPRESSIONS = """
{
   <insert_a_suppression_name_here>
   Memcheck:Leak
   ...
}
"""


def _find_build_targets(project: ProjectInfo) -> list[Path]:
    binaries: list[Path] = []
    for sf in project.source_files:
        if sf.path.name in ("main.cpp", "main.c", "Main.cpp", "Main.c"):
            binaries.append(sf.path.with_suffix(""))
    return binaries


def _build_project(project: ProjectInfo) -> str | None:
    build_system = project.build_system.value
    root = project.root

    if build_system == "cmake":
        import subprocess
        try:
            subprocess.run(
                ["cmake", "-B", "build", "-DCMAKE_BUILD_TYPE=Debug"],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=120,
            )
            result = subprocess.run(
                ["cmake", "--build", "build", "-j"],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=300,
            )
            if result.returncode == 0:
                return str(root / "build")
            return None
        except Exception:
            return None

    return None


class ValgrindAnalyzer(Analyzer):
    name = "valgrind"
    source = Source.VALGRIND

    def _tool_name(self) -> str:
        return "valgrind"

    def analyze(self, project: ProjectInfo) -> list[Finding]:
        findings: list[Finding] = []

        build_dir = _build_project(project)
        if not build_dir:
            return findings

        targets = _find_build_targets(project)
        if not targets:
            return findings

        for target in targets:
            binary = Path(build_dir) / target.name
            if not binary.exists():
                continue

            cmd = [
                "valgrind",
                "--leak-check=full",
                "--track-origins=yes",
                "--xml=yes",
                "--xml-file=/tmp/pair-agent-valgrind.xml",
                str(binary),
            ]

            _, stderr, rc = _run_tool(cmd, timeout=120)
            output = _tool_output("", stderr)

            xml_path = Path("/tmp/pair-agent-valgrind.xml")
            if xml_path.exists():
                findings.extend(self._parse_xml(xml_path, project.root))
                xml_path.unlink(missing_ok=True)

        return findings

    def _parse_xml(self, path: Path, root: Path) -> list[Finding]:
        findings: list[Finding] = []

        try:
            import xml.etree.ElementTree as ET
            tree = ET.parse(path)
            root_elem = tree.getroot()
        except Exception:
            return findings

        for error in root_elem.findall(".//error"):
            kind_elem = error.find("kind")
            kind = kind_elem.text if kind_elem is not None else "Unknown"

            what_elem = error.find("what")
            what = what_elem.text if what_elem is not None else ""

            stack = error.find("stack")
            file_path = root / "unknown"
            line = 0
            if stack is not None:
                frame = stack.find("frame")
                if frame is not None:
                    file_elem = frame.find("file")
                    if file_elem is not None and file_elem.text:
                        file_path = Path(file_elem.text)
                    line_elem = frame.find("line")
                    if line_elem is not None and line_elem.text:
                        line = int(line_elem.text)

            severity = Severity.ERROR
            if "lost" in kind.lower():
                severity = Severity.ERROR
            elif "conditional" in kind.lower():
                severity = Severity.WARNING

            findings.append(
                Finding(
                    message=f"Valgrind: {kind}: {what}".strip(),
                    category=Category.BUG,
                    severity=severity,
                    source=self.source,
                    location=Location(file=file_path, line=line),
                    code=f"valgrind/{kind}",
                )
            )

        return findings


class SanitizerAnalyzer(Analyzer):
    name = "sanitizers"
    source = Source.VALGRIND

    def _tool_name(self) -> str:
        return "clang"

    def analyze(self, project: ProjectInfo) -> list[Finding]:
        findings: list[Finding] = []

        for sf in project.source_files:
            if sf.path.suffix in (".h", ".hpp", ".hh", ".hxx"):
                continue

            include_args = []
            for inc_dir in project.include_dirs:
                include_args.append(f"-I{inc_dir}")

            lang_std = f"-std={project.cpp_standard or 'c++17'}"
            if sf.language.value == "c":
                lang_std = f"-std={project.c_standard or 'c17'}"

            cmd = [
                "clang",
                "-fsanitize=address,undefined",
                "-g",
                "-c",
                lang_std,
                *include_args,
                str(sf.path),
                "-o",
                f"/dev/null",
            ]

            stdout, stderr, rc = _run_tool(cmd, timeout=60)
            output = _tool_output(stdout, stderr)

            if rc != 0 and "sanitizer" in output.lower():
                finding = Finding(
                    message=f"Sanitizer compilation issue: {output[:300]}",
                    category=Category.BUG,
                    severity=Severity.WARNING,
                    source=self.source,
                    location=Location(file=sf.path, line=0),
                    code="sanitizer/build-error",
                )
                findings.append(finding)

        return findings
