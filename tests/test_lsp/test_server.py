from pathlib import Path

from pair_agent_lsp.server import (
    _is_c_cxx_file,
    _resolve_root,
    SEVERITY_MAP,
)
from lsprotocol.types import DiagnosticSeverity as LspDiag
from pair_agent.findings.models import Severity


def test_is_c_cxx_file():
    assert _is_c_cxx_file(Path("/a/b.c")) is True
    assert _is_c_cxx_file(Path("/a/b.cpp")) is True
    assert _is_c_cxx_file(Path("/a/b.h")) is True
    assert _is_c_cxx_file(Path("/a/b.hpp")) is True
    assert _is_c_cxx_file(Path("/a/b.py")) is False
    assert _is_c_cxx_file(Path("/a/b.txt")) is False
    assert _is_c_cxx_file(Path("/a/b")) is False


def test_severity_map():
    assert SEVERITY_MAP[Severity.CRITICAL] == LspDiag.Error
    assert SEVERITY_MAP[Severity.ERROR] == LspDiag.Error
    assert SEVERITY_MAP[Severity.WARNING] == LspDiag.Warning
    assert SEVERITY_MAP[Severity.INFO] == LspDiag.Information
    assert SEVERITY_MAP[Severity.STYLE] == LspDiag.Hint
