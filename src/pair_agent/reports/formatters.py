from __future__ import annotations

from pathlib import Path

from pair_agent.findings.models import AnalysisReport, Severity, Source

SEVERITY_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.ERROR: "\033[31m",
    Severity.WARNING: "\033[33m",
    Severity.INFO: "\033[34m",
    Severity.STYLE: "\033[35m",
}
RESET = "\033[0m"

SOURCE_LABELS: dict[Source, str] = {
    Source.CPPCHECK: "cppcheck",
    Source.CLANG_TIDY: "clang-tidy",
    Source.CLANG_ANALYZER: "clang-analyzer",
    Source.FLAWFINDER: "flawfinder",
    Source.CODEQL: "CodeQL",
    Source.VALGRIND: "valgrind",
    Source.LLM: "LLM",
}


def format_terminal(report: AnalysisReport) -> str:
    lines: list[str] = []

    if report.summary.get("total", 0) == 0:
        lines.append("\033[32mNo issues found.\033[0m")
        return "\n".join(lines)

    lines.append(f"\n{'─' * 60}")
    lines.append(f"  Analysis Report — {report.project}")
    lines.append(f"  Findings: {report.summary['total']} total")
    if report.summary["critical"]:
        lines.append(f"    Critical: {report.summary['critical']}")
    if report.summary["error"]:
        lines.append(f"    Errors:   {report.summary['error']}")
    if report.summary["warning"]:
        lines.append(f"    Warnings: {report.summary['warning']}")
    if report.summary["info"]:
        lines.append(f"    Info:     {report.summary['info']}")
    if report.summary["style"]:
        lines.append(f"    Style:    {report.summary['style']}")
    lines.append(f"{'─' * 60}")

    for i, finding in enumerate(report.findings, 1):
        color = SEVERITY_COLORS.get(finding.severity, "")
        label = SOURCE_LABELS.get(finding.source, "?")
        rel_path = _relative(finding.location.file)

        lines.append("")
        lines.append(
            f"{color}{finding.severity.value.upper():8s}{RESET} "
            f"[{label}] {rel_path}:{finding.location.line}"
        )
        if finding.location.column:
            lines[-1] += f":{finding.location.column}"
        lines.append(f"         {finding.message}")
        if finding.code:
            lines.append(f"         Checker: {finding.code}")
        if finding.cwe_id:
            lines.append(f"         {finding.cwe_id}")
        if finding.suggestion:
            lines.append(f"         Suggestion: {finding.suggestion}")

    lines.append(f"\n{'─' * 60}")
    return "\n".join(lines)


def format_json(report: AnalysisReport) -> str:
    import json
    from datetime import datetime

    def finding_dict(f):
        return {
            "message": f.message,
            "severity": f.severity.value,
            "category": f.category.value,
            "source": f.source.value,
            "location": {
                "file": str(f.location.file),
                "line": f.location.line,
                "column": f.location.column,
            },
            "code": f.code,
            "cwe_id": f.cwe_id,
            "suggestion": f.suggestion,
        }

    data = {
        "project": report.project,
        "timestamp": report.timestamp.isoformat(),
        "summary": report.summary,
        "findings": [finding_dict(f) for f in report.findings],
    }
    return json.dumps(data, indent=2)


def _relative(path: Path) -> str:
    try:
        return str(path.relative_to(Path.cwd()))
    except ValueError:
        return str(path)


def format_sarif(report: AnalysisReport) -> str:
    import json

    level_map = {
        Severity.CRITICAL: "error",
        Severity.ERROR: "error",
        Severity.WARNING: "warning",
        Severity.INFO: "note",
        Severity.STYLE: "note",
    }

    results = []
    for f in report.findings:
        level = level_map.get(f.severity, "warning")

        result = {
            "ruleId": f.code or "pair-agent/general",
            "level": level,
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": str(f.location.file.resolve()),
                        },
                        "region": {
                            "startLine": f.location.line or 1,
                        },
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": str(hash(f"{f.location.file}:{f.location.line}:{f.code}"))
            },
        }

        if f.location.column:
            result["locations"][0]["physicalLocation"]["region"]["startColumn"] = f.location.column
        if f.cwe_id:
            result["relationships"] = [
                {
                    "target": {
                        "id": f.cwe_id,
                        "toolComponent": {"name": "CWE", "guid": "FFC64C90-42B6-44CE-8BEB-F6B7DAE649E5"},
                    },
                    "kinds": ["relevant"],
                }
            ]
        if f.suggestion:
            result["message"]["text"] += f"\nSuggestion: {f.suggestion}"

        results.append(result)

    sarif_doc = {
        "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pair-agent",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/opencode-ai/pair-agent",
                    }
                },
                "results": results,
            }
        ],
    }

    return json.dumps(sarif_doc, indent=2)
