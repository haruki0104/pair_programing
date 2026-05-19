from datetime import datetime
from pathlib import Path

from pair_agent.findings.models import (
    AnalysisReport,
    Category,
    Finding,
    Location,
    Severity,
    Source,
)


def test_finding_defaults():
    f = Finding(
        message="test",
        category=Category.BUG,
        severity=Severity.ERROR,
        source=Source.CPPCHECK,
        location=Location(file=Path("/a.cpp"), line=10),
    )
    assert f.cwe_id == ""
    assert f.suggestion == ""
    assert f.raw_output == ""
    assert isinstance(f.timestamp, datetime)


def test_finding_key():
    f1 = Finding(
        message="test",
        category=Category.BUG,
        severity=Severity.ERROR,
        source=Source.CPPCHECK,
        location=Location(file=Path("/a.cpp"), line=10),
        code="some-check",
    )
    f2 = Finding(
        message="test2",
        category=Category.BUG,
        severity=Severity.ERROR,
        source=Source.CLANG_TIDY,
        location=Location(file=Path("/a.cpp"), line=10),
        code="some-check",
    )
    assert f1.key == f2.key


def test_severity_ordering():
    assert Severity.CRITICAL < Severity.ERROR
    assert Severity.ERROR < Severity.WARNING
    assert Severity.WARNING < Severity.INFO
    assert Severity.INFO < Severity.STYLE
    assert Severity.CRITICAL < Severity.STYLE


def test_analysis_report_add():
    report = AnalysisReport(project="test")
    f = Finding(
        message="test",
        category=Category.BUG,
        severity=Severity.ERROR,
        source=Source.CPPCHECK,
        location=Location(file=Path("/a.cpp"), line=10),
    )
    report.add(f)
    assert len(report.findings) == 1


def test_analysis_report_by_severity():
    report = AnalysisReport(project="test")
    report.add(Finding(message="e", category=Category.BUG, severity=Severity.ERROR, source=Source.CPPCHECK, location=Location(file=Path("/a.cpp"), line=1)))
    report.add(Finding(message="w", category=Category.BUG, severity=Severity.WARNING, source=Source.CPPCHECK, location=Location(file=Path("/a.cpp"), line=2)))
    report.add(Finding(message="e2", category=Category.BUG, severity=Severity.ERROR, source=Source.CPPCHECK, location=Location(file=Path("/a.cpp"), line=3)))

    by_sev = report.by_severity()
    assert len(by_sev[Severity.ERROR]) == 2
    assert len(by_sev[Severity.WARNING]) == 1


def test_analysis_report_by_category():
    report = AnalysisReport(project="test")
    report.add(Finding(message="s", category=Category.SECURITY, severity=Severity.ERROR, source=Source.CPPCHECK, location=Location(file=Path("/a.cpp"), line=1)))
    report.add(Finding(message="b", category=Category.BUG, severity=Severity.ERROR, source=Source.CPPCHECK, location=Location(file=Path("/a.cpp"), line=2)))

    by_cat = report.by_category()
    assert len(by_cat[Category.SECURITY]) == 1
    assert len(by_cat[Category.BUG]) == 1


def test_analysis_report_by_source():
    report = AnalysisReport(project="test")
    report.add(Finding(message="c", category=Category.BUG, severity=Severity.ERROR, source=Source.CPPCHECK, location=Location(file=Path("/a.cpp"), line=1)))
    report.add(Finding(message="t", category=Category.BUG, severity=Severity.ERROR, source=Source.CLANG_TIDY, location=Location(file=Path("/a.cpp"), line=2)))

    by_src = report.by_source()
    assert len(by_src[Source.CPPCHECK]) == 1
    assert len(by_src[Source.CLANG_TIDY]) == 1
