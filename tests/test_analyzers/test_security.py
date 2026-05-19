import re

from pair_agent.analyzers.security import (
    FLAWFINDER_LINE_RE,
    _extract_cwe,
    _flawfinder_category,
)
from pair_agent.findings.models import Category, Severity

from pair_agent.analyzers.security import RISK_TO_SEVERITY


class TestFlawfinderRegex:
    def test_matches_flawfinder(self, flawfinder_output):
        matches = list(FLAWFINDER_LINE_RE.finditer(flawfinder_output))
        assert len(matches) == 1

        m = matches[0]
        assert m.group(1).endswith("utils.cpp")
        assert m.group(2) == "9"
        assert m.group(3) == "5"
        assert m.group(4) == "4"
        assert m.group(5) == "buffer"
        assert "strcpy" in m.group(6)

    def test_multiple_lines(self):
        text = (
            "file1.c:10:5:  [3] (buffer) gets:No bounds checking [CWE-120].\n"
            "file2.c:20:3:  [2] (shell) system:Potential shell injection.\n"
        )
        matches = list(FLAWFINDER_LINE_RE.finditer(text))
        assert len(matches) == 2


class TestFlawfinderHelpers:
    def test_extract_cwe(self):
        assert _extract_cwe("buffer overflow (CWE-120). Consider...") == "CWE-120"
        assert _extract_cwe("no cwe") == ""

    def test_flawfinder_category(self):
        assert _flawfinder_category("buffer") == Category.SECURITY
        assert _flawfinder_category("shell") == Category.SECURITY
        assert _flawfinder_category("format") == Category.SECURITY
        assert _flawfinder_category("unknown") == Category.SECURITY

    def test_risk_to_severity(self):
        assert RISK_TO_SEVERITY[5] == Severity.CRITICAL
        assert RISK_TO_SEVERITY[4] == Severity.ERROR
        assert RISK_TO_SEVERITY[3] == Severity.WARNING
        assert RISK_TO_SEVERITY[1] == Severity.INFO
        assert RISK_TO_SEVERITY[0] == Severity.STYLE
