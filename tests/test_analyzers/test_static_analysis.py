import re
from pathlib import Path

from pair_agent.analyzers.static_analysis import (
    CLANG_ANALYZE_RE,
    CLANG_TIDY_RE,
    CPPCHECK_RE,
    _classify_category,
    _extract_cwe,
    _map_severity,
    _pick_severity,
)
from pair_agent.findings.models import Category, Severity


class TestCppcheckRegex:
    def test_matches_style(self, cppcheck_output):
        matches = list(CPPCHECK_RE.finditer(cppcheck_output))
        assert len(matches) == 2

        m = matches[0]
        assert m.group(1).endswith("main.cpp")
        assert m.group(2) == "6"
        assert m.group(3) == "11"
        assert m.group(4) == "style"
        assert "Variable" in m.group(5)
        assert m.group(6) == "unreadVariable"

    def test_skip_missing_include(self):
        text = "file.cpp:1:0:information:Include file not found.:missingIncludeSystem"
        matches = list(CPPCHECK_RE.finditer(text))
        assert len(matches) == 1


class TestClangTidyRegex:
    def test_matches_warning(self, clang_tidy_output):
        matches = list(CLANG_TIDY_RE.finditer(clang_tidy_output))
        assert len(matches) == 1

        m = matches[0]
        assert m.group(1).endswith("utils.cpp")
        assert m.group(2) == "9"
        assert m.group(3) == "5"
        assert m.group(4) == "warning"
        assert "strcpy" in m.group(5)

    def test_skips_notes(self):
        text = (
            "file.cpp:10:5: warning: some issue [check-name]\n"
            "file.cpp:10:5: note: this is a note [check-name]\n"
        )
        matches = list(CLANG_TIDY_RE.finditer(text))
        assert len(matches) == 1
        assert matches[0].group(4) == "warning"


class TestClangAnalyzeRegex:
    def test_matches_warning(self):
        text = "/path/file.cpp:9:5: warning: Call to 'strcpy' is insecure [security.insecureAPI.strcpy]\n"
        matches = list(CLANG_ANALYZE_RE.finditer(text))
        assert len(matches) == 1
        m = matches[0]
        assert m.group(1).endswith("file.cpp")
        assert m.group(2) == "9"


class TestHelpers:
    def test_classify_category_security(self):
        assert _classify_category("security.insecureAPI.strcpy") == Category.SECURITY

    def test_classify_category_bug(self):
        assert _classify_category("bugprone-null-deref") == Category.BUG
        assert _classify_category("clang-analyzer-core.NullDereference") == Category.BUG

    def test_classify_category_performance(self):
        assert _classify_category("performance-unnecessary-copy") == Category.PERFORMANCE
        assert _classify_category("clang-analyzer-optin.performance") == Category.PERFORMANCE

    def test_classify_category_style(self):
        assert _classify_category("readability-named-parameter") == Category.STYLE
        assert _classify_category("unreadVariable") == Category.STYLE

    def test_classify_category_code_quality(self):
        assert _classify_category("unusedFunction") == Category.CODE_QUALITY
        assert _classify_category("missingInclude") == Category.CODE_QUALITY

    def test_map_severity(self):
        assert _map_severity("error") == Severity.ERROR
        assert _map_severity("warning") == Severity.WARNING
        assert _map_severity("style") == Severity.STYLE
        assert _map_severity("information") == Severity.INFO
        assert _map_severity("unknown") == Severity.WARNING

    def test_pick_severity(self):
        assert _pick_severity("security.blah") == Severity.ERROR
        assert _pick_severity("bugprone-blah") == Severity.ERROR
        assert _pick_severity("performance-blah") == Severity.WARNING
        assert _pick_severity("readability-blah") == Severity.STYLE
        assert _pick_severity("misc-blah") == Severity.WARNING

    def test_extract_cwe(self):
        assert _extract_cwe("buffer overflow CWE-119") == "CWE-119"
        assert _extract_cwe("no cwe here") == ""
        assert _extract_cwe("multiple CWE-119 and CWE-120") == "CWE-119"
