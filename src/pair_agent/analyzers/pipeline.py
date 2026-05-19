from __future__ import annotations

import concurrent.futures
from pathlib import Path

from pair_agent.analyzers.base import Analyzer
from pair_agent.analyzers.dynamic_analysis import SanitizerAnalyzer, ValgrindAnalyzer
from pair_agent.analyzers.llm_review import LLMReviewAnalyzer
from pair_agent.analyzers.security import CodeQLAnalyzer, FlawFinderAnalyzer
from pair_agent.analyzers.static_analysis import ClangStaticAnalyzer, ClangTidyAnalyzer, CppcheckAnalyzer
from pair_agent.config import AgentConfig
from pair_agent.findings.models import AnalysisReport, Finding, Severity
from pair_agent.scanner.models import ProjectInfo

STATIC_ANALYZERS: dict[str, type[Analyzer]] = {
    "cppcheck": CppcheckAnalyzer,
    "clang-tidy": ClangTidyAnalyzer,
    "clang-analyzer": ClangStaticAnalyzer,
}

SECURITY_ANALYZERS: dict[str, type[Analyzer]] = {
    "flawfinder": FlawFinderAnalyzer,
    "codeql": CodeQLAnalyzer,
}

DYNAMIC_ANALYZERS: dict[str, type[Analyzer]] = {
    "valgrind": ValgrindAnalyzer,
    "sanitizers": SanitizerAnalyzer,
}


def _deduplicate(findings: list[Finding]) -> list[Finding]:
    severity_order = [Severity.CRITICAL, Severity.ERROR, Severity.WARNING, Severity.INFO, Severity.STYLE]
    seen: set[str] = set()
    unique: list[Finding] = []
    for f in sorted(findings, key=lambda x: severity_order.index(x.severity)):
        key = f.key
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def _collect_analyzers(config: AgentConfig, feature: str | None = None) -> list[Analyzer]:
    analyzers: list[Analyzer] = []

    if "static" in config.analyzers.enable:
        for tool in config.analyzers.static.tools:
            cls = STATIC_ANALYZERS.get(tool)
            if cls is None:
                continue
            analyzer = cls()
            if analyzer.is_available():
                analyzers.append(analyzer)

    if "security" in config.analyzers.enable:
        for tool in config.analyzers.security.tools:
            cls = SECURITY_ANALYZERS.get(tool)
            if cls is None:
                continue
            analyzer = cls()
            if analyzer.is_available():
                analyzers.append(analyzer)

    if config.analyzers.dynamic.enable:
        for tool in config.analyzers.dynamic.tools:
            cls = DYNAMIC_ANALYZERS.get(tool)
            if cls is None:
                continue
            analyzer = cls()
            if analyzer.is_available():
                analyzers.append(analyzer)

    llm_categories = {"architecture", "quality"}
    if llm_categories & set(config.analyzers.enable):
        llm = LLMReviewAnalyzer(config.llm, feature=feature)
        if llm.is_available():
            analyzers.append(llm)

    return analyzers


def run_analyzers(
    project: ProjectInfo,
    config: AgentConfig,
    feature: str | None = None,
) -> AnalysisReport:
    report = AnalysisReport(project=project.name)

    all_findings: list[Finding] = []
    analyzers_to_run = _collect_analyzers(config, feature=feature)

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
        future_map = {
            executor.submit(analyzer.analyze, project): analyzer
            for analyzer in analyzers_to_run
        }
        for future in concurrent.futures.as_completed(future_map):
            analyzer = future_map[future]
            try:
                findings = future.result()
                all_findings.extend(findings)
            except Exception:
                pass

    all_findings = _deduplicate(all_findings)

    severity_order = [Severity.CRITICAL, Severity.ERROR, Severity.WARNING, Severity.INFO, Severity.STYLE]
    threshold_idx = severity_order.index(
        Severity(config.report.severity_threshold) if hasattr(config, "report") else Severity.WARNING
    )

    for finding in all_findings:
        if severity_order.index(finding.severity) <= threshold_idx:
            report.add(finding)

    report.summary = {
        "total": len(report.findings),
        "critical": sum(1 for f in report.findings if f.severity == Severity.CRITICAL),
        "error": sum(1 for f in report.findings if f.severity == Severity.ERROR),
        "warning": sum(1 for f in report.findings if f.severity == Severity.WARNING),
        "info": sum(1 for f in report.findings if f.severity == Severity.INFO),
        "style": sum(1 for f in report.findings if f.severity == Severity.STYLE),
    }

    return report
