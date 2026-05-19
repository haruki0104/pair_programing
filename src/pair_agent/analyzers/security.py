from __future__ import annotations

import json
import re
from pathlib import Path

from pair_agent.analyzers.base import Analyzer, _run_tool, _tool_output
from pair_agent.findings.models import Category, Finding, Location, Severity, Source
from pair_agent.scanner.models import ProjectInfo

FLAWFINDER_LINE_RE = re.compile(
    r"^(.+?):(\d+):(\d+):\s*\[(\d+)\]\s*\((\w+)\)\s*(.+?)$",
    re.MULTILINE,
)

RISK_TO_SEVERITY: dict[int, Severity] = {
    5: Severity.CRITICAL,
    4: Severity.ERROR,
    3: Severity.WARNING,
    2: Severity.INFO,
    1: Severity.INFO,
    0: Severity.STYLE,
}

FLAWFINDER_CATEGORY_MAP: dict[str, Category] = {
    "buffer": Category.SECURITY,
    "format": Category.SECURITY,
    "shell": Category.SECURITY,
    "race": Category.SECURITY,
    "misc": Category.SECURITY,
    "crypto": Category.SECURITY,
}


def _flawfinder_category(category: str) -> Category:
    return FLAWFINDER_CATEGORY_MAP.get(category.lower(), Category.SECURITY)


def _extract_cwe(text: str) -> str:
    m = re.search(r"CWE-(\d+)", text, re.IGNORECASE)
    return f"CWE-{m.group(1)}" if m else ""


class FlawFinderAnalyzer(Analyzer):
    name = "flawfinder"
    source = Source.FLAWFINDER

    def _tool_name(self) -> str:
        return "flawfinder"

    def analyze(self, project: ProjectInfo) -> list[Finding]:
        findings: list[Finding] = []
        source_files = [str(sf.path) for sf in project.source_files]
        if not source_files:
            return findings

        cmd = [
            "flawfinder",
            "--columns",
            "--quiet",
            "--dataonly",
            "--singleline",
            "--minlevel=0",
            *source_files,
        ]

        stdout, stderr, _ = _run_tool(cmd, timeout=60)
        output = _tool_output(stdout, stderr)

        for match in FLAWFINDER_LINE_RE.finditer(output):
            file_path, line_str, col_str, risk_str, category, message = match.groups()
            risk = int(risk_str)

            cwe_id = _extract_cwe(message)

            loc = Location(
                file=Path(file_path),
                line=int(line_str),
                column=int(col_str),
            )

            findings.append(
                Finding(
                    message=message.strip(),
                    category=_flawfinder_category(category),
                    severity=RISK_TO_SEVERITY.get(risk, Severity.WARNING),
                    source=self.source,
                    location=loc,
                    code=f"flawfinder/{category}",
                    cwe_id=cwe_id,
                    raw_output=match.group(0),
                )
            )

        return findings


class CodeQLAnalyzer(Analyzer):
    name = "codeql"
    source = Source.CODEQL

    def _tool_name(self) -> str:
        return "codeql"

    def is_available(self) -> bool:
        import shutil
        return shutil.which("codeql") is not None

    def analyze(self, project: ProjectInfo) -> list[Finding]:
        findings: list[Finding] = []

        cmd = [
            "codeql",
            "database",
            "create",
            "--language=cpp",
            "--source-root",
            str(project.root),
            str(project.root / ".pair-agent-codeql-db"),
        ]

        stdout, stderr, rc = _run_tool(cmd, timeout=300)
        output = _tool_output(stdout, stderr)

        if rc != 0:
            return findings

        analyze_cmd = [
            "codeql",
            "database",
            "analyze",
            str(project.root / ".pair-agent-codeql-db"),
            "--format=sarif-latest",
            "--output",
            str(project.root / ".pair-agent-codeql-results.sarif"),
        ]

        stdout2, stderr2, rc2 = _run_tool(analyze_cmd, timeout=300)
        output2 = _tool_output(stdout2, stderr2)

        sarif_path = project.root / ".pair-agent-codeql-results.sarif"
        if sarif_path.exists():
            findings = self._parse_sarif(sarif_path)
            sarif_path.unlink(missing_ok=True)

        db_path = project.root / ".pair-agent-codeql-db"
        if db_path.exists():
            import shutil
            shutil.rmtree(db_path, ignore_errors=True)

        return findings

    def _parse_sarif(self, path: Path) -> list[Finding]:
        findings: list[Finding] = []
        try:
            data = json.loads(path.read_text())
        except (json.JSONDecodeError, OSError):
            return findings

        for run in data.get("runs", []):
            for result in run.get("results", []):
                loc_data = result.get("locations", [{}])[0].get("physicalLocation", {})
                region = loc_data.get("region", {})
                artifact = loc_data.get("artifactLocation", {})

                file_path = artifact.get("uri", "")
                line = region.get("startLine", 0)
                col = region.get("startColumn", 0)

                message = result.get("message", {}).get("text", "")
                rule_id = result.get("ruleId", "")
                level = result.get("level", "warning")

                cwe_id = ""
                for relation in result.get("relationships", []):
                    target = relation.get("target", {})
                    tid = target.get("id", "")
                    if tid.startswith("CWE-"):
                        cwe_id = tid
                        break

                severity_map = {
                    "error": Severity.ERROR,
                    "warning": Severity.WARNING,
                    "note": Severity.INFO,
                    "none": Severity.STYLE,
                }

                findings.append(
                    Finding(
                        message=message,
                        category=Category.SECURITY,
                        severity=severity_map.get(level, Severity.WARNING),
                        source=self.source,
                        location=Location(
                            file=Path(file_path),
                            line=line,
                            column=col,
                        ),
                        code=rule_id,
                        cwe_id=cwe_id,
                    )
                )

        return findings
