import json
from pathlib import Path

import pytest

from pair_agent.findings.models import (
    AnalysisReport,
    Category,
    Finding,
    Location,
    Severity,
    Source,
)
from pair_agent.reports.formatters import format_json, format_sarif, format_terminal


@pytest.fixture
def report():
    r = AnalysisReport(project="test")
    r.add(Finding(
        message="buffer overflow in strcpy",
        category=Category.SECURITY,
        severity=Severity.ERROR,
        source=Source.FLAWFINDER,
        location=Location(file=Path("/project/src/main.cpp"), line=42, column=5),
        code="flawfinder/buffer",
        cwe_id="CWE-120",
        suggestion="Use strlcpy instead",
    ))
    r.add(Finding(
        message="unused variable",
        category=Category.CODE_QUALITY,
        severity=Severity.STYLE,
        source=Source.CPPCHECK,
        location=Location(file=Path("/project/src/utils.cpp"), line=10),
        code="unreadVariable",
    ))
    r.summary = {"total": 2, "critical": 0, "error": 1, "warning": 0, "info": 0, "style": 1}
    return r


def test_format_terminal_empty():
    report = AnalysisReport(project="test")
    output = format_terminal(report)
    assert "No issues found" in output


def test_format_terminal_with_findings(report):
    output = format_terminal(report)
    assert "buffer overflow" in output
    assert "unused variable" in output
    assert "ERROR" in output
    assert "STYLE" in output
    assert "CWE-120" in output


def test_format_json(report):
    output = format_json(report)
    data = json.loads(output)
    assert data["project"] == "test"
    assert len(data["findings"]) == 2
    assert data["findings"][0]["severity"] == "error"
    assert data["findings"][1]["severity"] == "style"
    assert data["findings"][0]["cwe_id"] == "CWE-120"
    assert data["findings"][0]["code"] == "flawfinder/buffer"


def test_format_sarif(report):
    output = format_sarif(report)
    data = json.loads(output)
    assert data["version"] == "2.1.0"
    assert "$schema" in data
    assert len(data["runs"]) == 1
    results = data["runs"][0]["results"]
    assert len(results) == 2

    error_result = results[0]
    assert error_result["level"] == "error"
    assert "buffer overflow" in error_result["message"]["text"]
    assert "CWE-120" in str(error_result.get("relationships", []))


def test_sarif_severity_mapping():
    report = AnalysisReport(project="test")
    report.add(Finding(
        message="critical", category=Category.SECURITY, severity=Severity.CRITICAL,
        source=Source.FLAWFINDER, location=Location(file=Path("/a.c"), line=1),
    ))
    report.add(Finding(
        message="info", category=Category.SECURITY, severity=Severity.INFO,
        source=Source.FLAWFINDER, location=Location(file=Path("/a.c"), line=2),
    ))
    report.summary = {"total": 2, "critical": 1, "error": 0, "warning": 0, "info": 1, "style": 0}

    output = format_sarif(report)
    data = json.loads(output)
    results = data["runs"][0]["results"]
    levels = {r["level"] for r in results}
    assert "error" in levels
    assert "note" in levels
