from pathlib import Path

from pair_agent.analyzers.pipeline import _deduplicate, run_analyzers
from pair_agent.config import AgentConfig
from pair_agent.findings.models import (
    Category,
    Finding,
    Location,
    Severity,
    Source,
)
from pair_agent.scanner.models import ProjectInfo, SourceFile


def test_deduplicate_prefers_higher_severity():
    findings = [
        Finding(
            message="issue",
            category=Category.BUG,
            severity=Severity.INFO,
            source=Source.CPPCHECK,
            location=Location(file=Path("/a.cpp"), line=10),
            code="check-id",
        ),
        Finding(
            message="issue",
            category=Category.BUG,
            severity=Severity.ERROR,
            source=Source.CLANG_TIDY,
            location=Location(file=Path("/a.cpp"), line=10),
            code="check-id",
        ),
    ]
    deduped = _deduplicate(findings)
    assert len(deduped) == 1
    assert deduped[0].severity == Severity.ERROR


def test_deduplicate_different_locations():
    findings = [
        Finding(
            message="a", category=Category.BUG, severity=Severity.ERROR,
            source=Source.CPPCHECK, location=Location(file=Path("/a.cpp"), line=10), code="c1",
        ),
        Finding(
            message="b", category=Category.BUG, severity=Severity.ERROR,
            source=Source.CPPCHECK, location=Location(file=Path("/a.cpp"), line=20), code="c2",
        ),
    ]
    deduped = _deduplicate(findings)
    assert len(deduped) == 2


def test_deduplicate_preserves_order():
    findings = [
        Finding(
            message="low", category=Category.BUG, severity=Severity.INFO,
            source=Source.CPPCHECK, location=Location(file=Path("/a.cpp"), line=10), code="c",
        ),
        Finding(
            message="high", category=Category.BUG, severity=Severity.ERROR,
            source=Source.CLANG_TIDY, location=Location(file=Path("/a.cpp"), line=10), code="c",
        ),
    ]
    deduped = _deduplicate(findings)
    assert deduped[0].severity == Severity.ERROR
    assert deduped[0].message == "high"


def test_run_analyzers_empty_project():
    project = ProjectInfo(
        root=Path("/tmp"),
        name="empty",
        source_files=[],
    )
    cfg = AgentConfig()
    cfg.analyzers.enable = []  # no analyzers
    report = run_analyzers(project, cfg)
    assert report.summary["total"] == 0
    assert len(report.findings) == 0
