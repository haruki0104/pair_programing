from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path


class Severity(Enum):
    CRITICAL = "critical"
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"
    STYLE = "style"

    def __lt__(self, other: Severity) -> bool:
        order = [Severity.CRITICAL, Severity.ERROR, Severity.WARNING, Severity.INFO, Severity.STYLE]
        return order.index(self) < order.index(other)


class Category(Enum):
    SECURITY = "security"
    BUG = "bug"
    PERFORMANCE = "performance"
    CODE_QUALITY = "code-quality"
    ARCHITECTURE = "architecture"
    STYLE = "style"


class Source(Enum):
    CPPCHECK = "cppcheck"
    CLANG_TIDY = "clang-tidy"
    CLANG_ANALYZER = "clang-analyzer"
    FLAWFINDER = "flawfinder"
    CODEQL = "codeql"
    VALGRIND = "valgrind"
    LLM = "llm"


@dataclass
class Location:
    file: Path
    line: int
    column: int = 0
    end_line: int = 0
    end_column: int = 0


@dataclass
class Finding:
    message: str
    category: Category
    severity: Severity
    source: Source
    location: Location
    code: str = ""
    cwe_id: str = ""
    suggestion: str = ""
    raw_output: str = ""
    timestamp: datetime = field(default_factory=datetime.now)

    @property
    def key(self) -> str:
        return f"{self.location.file}:{self.location.line}:{self.code}"


@dataclass
class AnalysisReport:
    project: str
    timestamp: datetime = field(default_factory=datetime.now)
    findings: list[Finding] = field(default_factory=list)
    summary: dict[str, int] = field(default_factory=dict)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def by_severity(self) -> dict[Severity, list[Finding]]:
        result: dict[Severity, list[Finding]] = {}
        for f in self.findings:
            result.setdefault(f.severity, []).append(f)
        return result

    def by_category(self) -> dict[Category, list[Finding]]:
        result: dict[Category, list[Finding]] = {}
        for f in self.findings:
            result.setdefault(f.category, []).append(f)
        return result

    def by_source(self) -> dict[Source, list[Finding]]:
        result: dict[Source, list[Finding]] = {}
        for f in self.findings:
            result.setdefault(f.source, []).append(f)
        return result
