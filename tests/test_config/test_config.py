from pathlib import Path

from pair_agent.config import AgentConfig, LLMConfig


def test_default_config():
    cfg = AgentConfig()
    assert cfg.project.c_standard == ""
    assert cfg.project.cpp_standard == ""
    assert "static" in cfg.analyzers.enable
    assert "security" in cfg.analyzers.enable
    assert "cppcheck" in cfg.analyzers.static.tools
    assert cfg.llm.provider == "openai"
    assert cfg.llm.model == "gpt-4o"
    assert cfg.report.format == "terminal"
    assert cfg.report.severity_threshold == "warning"


def test_load_from_file(tmp_path):
    config_file = tmp_path / "pair_agent.toml"
    config_file.write_text("""
[project]
c_standard = "c11"
cpp_standard = "c++17"

[analyzers]
enable = ["static", "security"]

[analyzers.static]
tools = ["cppcheck"]

[report]
format = "json"
severity_threshold = "error"
""")
    cfg = AgentConfig.load(config_file)
    assert cfg.project.c_standard == "c11"
    assert cfg.project.cpp_standard == "c++17"
    assert cfg.analyzers.enable == ["static", "security"]
    assert cfg.analyzers.static.tools == ["cppcheck"]
    assert cfg.report.format == "json"
    assert cfg.report.severity_threshold == "error"


def test_load_from_pyproject(tmp_path):
    config_file = tmp_path / "pyproject.toml"
    config_file.write_text("""
[tool.pair-agent.project]
c_standard = "c17"

[tool.pair-agent.analyzers]
enable = ["static"]

[tool.pair-agent.report]
format = "sarif"
""")
    cfg = AgentConfig.load(config_file)
    assert cfg.project.c_standard == "c17"
    assert cfg.analyzers.enable == ["static"]
    assert cfg.report.format == "sarif"


def test_llm_config_resolve_api_key():
    import os

    cfg = LLMConfig()
    assert cfg.resolve_api_key() == ""

    cfg.api_key = "sk-test-key"
    assert cfg.resolve_api_key() == "sk-test-key"

    old = os.environ.pop("OPENAI_API_KEY", None)
    os.environ["OPENAI_API_KEY"] = "sk-env-key"
    cfg2 = LLMConfig()
    assert cfg2.resolve_api_key() == "sk-env-key"
    if old is not None:
        os.environ["OPENAI_API_KEY"] = old
    else:
        del os.environ["OPENAI_API_KEY"]


def test_load_nonexistent_returns_default():
    cfg = AgentConfig.load(Path("/nonexistent/config.toml"))
    assert isinstance(cfg.project.c_standard, str)
    assert cfg.llm.provider == "openai"
