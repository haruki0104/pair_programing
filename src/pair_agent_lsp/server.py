from __future__ import annotations

import os
from pathlib import Path

from lsprotocol.types import (
    Diagnostic,
    DiagnosticSeverity,
    Position,
    Range,
    TEXT_DOCUMENT_DID_OPEN,
    TEXT_DOCUMENT_DID_SAVE,
    DidOpenTextDocumentParams,
    DidSaveTextDocumentParams,
)
from pygls.lsp.server import LanguageServer

from pair_agent.analyzers.pipeline import run_analyzers
from pair_agent.config import AgentConfig
from pair_agent.findings.models import Severity
from pair_agent.scanner.project_scanner import scan_project

SEVERITY_MAP = {
    Severity.CRITICAL: DiagnosticSeverity.Error,
    Severity.ERROR: DiagnosticSeverity.Error,
    Severity.WARNING: DiagnosticSeverity.Warning,
    Severity.INFO: DiagnosticSeverity.Information,
    Severity.STYLE: DiagnosticSeverity.Hint,
}

C_CXX_EXTENSIONS = {".c", ".h", ".cpp", ".hpp", ".cc", ".hh", ".cxx", ".hxx"}


class PairAgentLanguageServer(LanguageServer):
    config: AgentConfig = AgentConfig.load()
    workspace_root: Path = Path.cwd()


server = PairAgentLanguageServer(name="pair-agent-lsp", version="0.1.0")


def _is_c_cxx_file(path: Path) -> bool:
    return path.suffix.lower() in C_CXX_EXTENSIONS


def _findings_to_diagnostics(project_root: Path, findings: list) -> dict[str, list[Diagnostic]]:
    diags: dict[str, list[Diagnostic]] = {}

    for finding in findings:
        file_path = finding.location.file
        if not file_path.is_absolute():
            file_path = project_root / file_path
        uri = str(file_path.resolve())

        if uri not in diags:
            diags[uri] = []

        sev = SEVERITY_MAP.get(finding.severity, DiagnosticSeverity.Warning)
        line = max(0, finding.location.line - 1)
        col = max(0, finding.location.column - 1)

        diagnostic = Diagnostic(
            range=Range(
                start=Position(line=line, character=col),
                end=Position(line=line, character=col + 1),
            ),
            message=finding.message,
            severity=sev,
            source=finding.source.value,
            code=finding.code,
        )
        diags[uri].append(diagnostic)

    return diags


@server.feature(TEXT_DOCUMENT_DID_SAVE)
async def on_save(ls: PairAgentLanguageServer, params: DidSaveTextDocumentParams) -> None:
    file_path = Path(params.text_document.uri.replace("file://", ""))
    if not _is_c_cxx_file(file_path):
        return

    project_root = _resolve_root(ls)
    try:
        project = scan_project(project_root)
        report = run_analyzers(project, ls.config)
        _publish(ls, project_root, report.findings)
    except Exception as e:
        ls.show_message(f"pair-agent: analysis error: {e}")


@server.feature(TEXT_DOCUMENT_DID_OPEN)
async def on_open(ls: PairAgentLanguageServer, params: DidOpenTextDocumentParams) -> None:
    file_path = Path(params.text_document.uri.replace("file://", ""))
    if not _is_c_cxx_file(file_path):
        return

    project_root = _resolve_root(ls)
    try:
        project = scan_project(project_root)
        report = run_analyzers(project, ls.config)
        _publish(ls, project_root, report.findings)
    except Exception:
        pass


def _resolve_root(ls: PairAgentLanguageServer) -> Path:
    try:
        folders = ls.workspace.folders
        if folders:
            return Path(list(folders.values())[0].uri.replace("file://", ""))
    except Exception:
        pass
    root_uri = getattr(ls.workspace, 'root_uri', None)
    if root_uri:
        return Path(root_uri.replace("file://", ""))
    root_path = getattr(ls.workspace, 'root_path', None)
    if root_path:
        return Path(root_path)
    return ls.workspace_root


def _publish(ls: PairAgentLanguageServer, project_root: Path, findings: list) -> None:
    diags = _findings_to_diagnostics(project_root, findings)
    for uri, diagnostics in diags.items():
        ls.text_document_publish_diagnostics(uri, diagnostics)


def main() -> None:
    server.start_io()


if __name__ == "__main__":
    main()
