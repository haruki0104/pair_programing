from __future__ import annotations

import re
from pathlib import Path

from pair_agent.analyzers.base import Analyzer, _run_tool, _tool_output
from pair_agent.findings.models import Category, Finding, Location, Severity, Source
from pair_agent.scanner.models import ProjectInfo

CPPCHECK_TEMPLATE = "{file}:{line}:{column}:{severity}:{message}:{id}"
CPPCHECK_RE = re.compile(
    r"^(.+?):(\d+):(\d+):(\w+):(.+?):(\S+)$", re.MULTILINE
)

CLANG_TIDY_RE = re.compile(
    r"^(.+?):(\d+):(\d+):\s*(warning|error):\s*(.+?)\s+\[(.+?)\]$", re.MULTILINE
)

CLANG_ANALYZE_RE = re.compile(
    r"^(.+?):(\d+):(\d+):\s*warning:\s*(.+?)\s*\[(.+?)\]$", re.MULTILINE
)

_SEVERITY_MAP = {
    "error": Severity.ERROR,
    "warning": Severity.WARNING,
    "style": Severity.STYLE,
    "performance": Severity.WARNING,
    "portability": Severity.INFO,
    "information": Severity.INFO,
    "note": Severity.INFO,
}

_CHECKER_CATEGORY_MAP: dict[str, Category] = {
    "security": Category.SECURITY,
    "unix": Category.SECURITY,
    "bugprone": Category.BUG,
    "clang-analyzer-core": Category.BUG,
    "clang-analyzer-cplusplus": Category.BUG,
    "clang-analyzer-deadcode": Category.BUG,
    "clang-analyzer-nullability": Category.BUG,
    "clang-analyzer-optin": Category.PERFORMANCE,
    "clang-analyzer-osx": Category.SECURITY,
    "clang-analyzer-security": Category.SECURITY,
    "clang-analyzer-unix": Category.SECURITY,
    "cppcoreguidelines": Category.CODE_QUALITY,
    "performance": Category.PERFORMANCE,
    "modernize": Category.CODE_QUALITY,
    "readability": Category.STYLE,
    "misc": Category.BUG,
    "unusedFunction": Category.CODE_QUALITY,
    "missingInclude": Category.CODE_QUALITY,
    "unreadVariable": Category.STYLE,
}


def _classify_category(checker: str, severity_str: str = "") -> Category:
    if severity_str == "unusedFunction":
        return Category.CODE_QUALITY
    checker_lower = checker.lower()
    for prefix, cat in _CHECKER_CATEGORY_MAP.items():
        if checker_lower.startswith(prefix.lower()):
            return cat
    if "security" in checker_lower:
        return Category.SECURITY
    return Category.CODE_QUALITY


def _map_severity(severity_str: str) -> Severity:
    return _SEVERITY_MAP.get(severity_str.lower(), Severity.WARNING)


def _pick_severity(checker: str, default: Severity = Severity.WARNING) -> Severity:
    checker_lower = checker.lower()
    if "security" in checker_lower or "cwe" in checker_lower:
        return Severity.ERROR
    if "bug" in checker_lower or "core" in checker_lower:
        return Severity.ERROR
    if "performance" in checker_lower:
        return Severity.WARNING
    if "style" in checker_lower or "readability" in checker_lower:
        return Severity.STYLE
    return default


def _extract_cwe(message: str) -> str:
    m = re.search(r"CWE-(\d+)", message, re.IGNORECASE)
    return f"CWE-{m.group(1)}" if m else ""


class CppcheckAnalyzer(Analyzer):
    name = "cppcheck"
    source = Source.CPPCHECK

    def _tool_name(self) -> str:
        return "cppcheck"

    def analyze(self, project: ProjectInfo) -> list[Finding]:
        findings: list[Finding] = []
        source_files = [str(sf.path) for sf in project.source_files]
        if not source_files:
            return findings

        include_args = []
        for inc_dir in project.include_dirs:
            include_args.extend(["-I", str(inc_dir)])

        cmd = [
            "cppcheck",
            f"--template={CPPCHECK_TEMPLATE}",
            "--enable=all",
            "--inline-suppr",
            "--suppress=missingIncludeSystem",
            *include_args,
            *source_files,
        ]

        stdout, stderr, _ = _run_tool(cmd)

        output = _tool_output(stdout, stderr)

        for match in CPPCHECK_RE.finditer(output):
            file_path, line_str, col_str, sev, msg, checker_id = match.groups()
            if checker_id in ("missingIncludeSystem", "checkersReport"):
                continue

            loc = Location(
                file=Path(file_path) if file_path != "nofile" else project.root,
                line=int(line_str),
                column=int(col_str),
            )

            findings.append(
                Finding(
                    message=msg.strip(),
                    category=_classify_category(checker_id, sev),
                    severity=_map_severity(sev),
                    source=self.source,
                    location=loc,
                    code=checker_id,
                    cwe_id=_extract_cwe(msg),
                )
            )

        return findings


class ClangTidyAnalyzer(Analyzer):
    name = "clang-tidy"
    source = Source.CLANG_TIDY

    def _tool_name(self) -> str:
        return "clang-tidy"

    def analyze(self, project: ProjectInfo) -> list[Finding]:
        findings: list[Finding] = []

        for sf in project.source_files:
            if sf.path.suffix in (".h", ".hpp", ".hh", ".hxx"):
                continue

            include_args = []
            for inc_dir in project.include_dirs:
                include_args.append(f"-I{inc_dir}")

            extra_args = ["--extra-arg-before=--extra-arg-before="]
            cmd = [
                "clang-tidy",
                "--quiet",
                str(sf.path),
                "--",
                f"-std={project.cpp_standard or 'c++17'}",
                *include_args,
            ]

            stdout, stderr, _ = _run_tool(cmd, timeout=60)
            output = _tool_output(stdout, stderr)

            for match in CLANG_TIDY_RE.finditer(output):
                file_path, line_str, col_str, sev, msg, checker = match.groups()
                if sev == "note":
                    continue

                loc = Location(
                    file=Path(file_path),
                    line=int(line_str),
                    column=int(col_str),
                )

                findings.append(
                    Finding(
                        message=msg.strip(),
                        category=_classify_category(checker),
                        severity=_pick_severity(checker),
                        source=self.source,
                        location=loc,
                        code=checker,
                        cwe_id=_extract_cwe(msg),
                    )
                )

        return findings


class ClangStaticAnalyzer(Analyzer):
    name = "clang-analyzer"
    source = Source.CLANG_ANALYZER

    def _tool_name(self) -> str:
        return "clang"

    def analyze(self, project: ProjectInfo) -> list[Finding]:
        findings: list[Finding] = []

        for sf in project.source_files:
            if sf.path.suffix in (".h", ".hpp", ".hh", ".hxx", ".hxx"):
                continue

            include_args = []
            for inc_dir in project.include_dirs:
                include_args.append(f"-I{inc_dir}")

            cmd = [
                "clang",
                "--analyze",
                "-Xanalyzer",
                "-analyzer-output=text",
                "-Xclang",
                "-analyzer-config",
                "-Xclang",
                "aggressive-binary-operation-skip-set=0",
                *include_args,
                str(sf.path),
            ]

            stdout, stderr, _ = _run_tool(cmd, timeout=60)
            output = _tool_output(stdout, stderr)

            for match in CLANG_ANALYZE_RE.finditer(output):
                file_path, line_str, col_str, msg, checker = match.groups()

                loc = Location(
                    file=Path(file_path),
                    line=int(line_str),
                    column=int(col_str),
                )

                findings.append(
                    Finding(
                        message=msg.strip(),
                        category=_classify_category(checker),
                        severity=_pick_severity(checker),
                        source=self.source,
                        location=loc,
                        code=checker,
                        cwe_id=_extract_cwe(msg),
                    )
                )

        return findings
