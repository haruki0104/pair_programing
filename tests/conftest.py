from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures" / "sample_project"


@pytest.fixture
def sample_project_root() -> Path:
    return FIXTURES


@pytest.fixture
def sample_cpp_file() -> Path:
    return FIXTURES / "src" / "utils.cpp"


@pytest.fixture
def sample_main_file() -> Path:
    return FIXTURES / "src" / "main.cpp"


@pytest.fixture
def sample_header() -> Path:
    return FIXTURES / "include" / "utils.hpp"


@pytest.fixture
def cppcheck_output() -> str:
    return (
        "tests/fixtures/sample_project/src/main.cpp:6:11:style:"
        "Variable 'x' is assigned a value that is never used.:unreadVariable\n"
        "tests/fixtures/sample_project/src/utils.cpp:4:0:style:"
        "The function 'add' is never used.:unusedFunction\n"
    )


@pytest.fixture
def clang_tidy_output() -> str:
    return (
        "/home/user/project/src/utils.cpp:9:5: warning: "
        "Call to function 'strcpy' is insecure as it does not provide "
        "bounding of the memory buffer. Replace unbounded copy functions "
        "with analogous functions that support length arguments such as "
        "'strlcpy'. CWE-119 "
        "[clang-analyzer-security.insecureAPI.strcpy]\n"
    )


@pytest.fixture
def flawfinder_output() -> str:
    return (
        "tests/fixtures/sample_project/src/utils.cpp:9:5:  [4] (buffer) "
        "strcpy:Does not check for buffer overflows when copying to "
        "destination [MS-banned] (CWE-120).  Consider using snprintf, "
        "strcpy_s, or strlcpy (warning: strncpy easily misused). \n"
    )
