from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class StaticAnalyzerConfig:
    enable: bool = True
    tools: list[str] = field(default_factory=lambda: ["cppcheck", "clang-tidy", "clang-analyzer"])


@dataclass
class SecurityAnalyzerConfig:
    enable: bool = True
    tools: list[str] = field(default_factory=lambda: ["flawfinder", "codeql"])


@dataclass
class DynamicAnalyzerConfig:
    enable: bool = False
    tools: list[str] = field(default_factory=lambda: ["valgrind", "sanitizers"])


@dataclass
class AnalyzersConfig:
    enable: list[str] = field(default_factory=lambda: ["static", "security", "architecture", "quality"])
    static: StaticAnalyzerConfig = field(default_factory=StaticAnalyzerConfig)
    security: SecurityAnalyzerConfig = field(default_factory=SecurityAnalyzerConfig)
    dynamic: DynamicAnalyzerConfig = field(default_factory=DynamicAnalyzerConfig)


@dataclass
class LLMConfig:
    provider: str = "openai"
    model: str = "gpt-4o"
    api_key: str = ""
    temperature: float = 0.2
    max_tokens: int = 4096

    def resolve_api_key(self) -> str:
        if self.api_key:
            return self.api_key
        key = os.environ.get("OPENAI_API_KEY", "")
        if key:
            return key
        return ""


@dataclass
class ReportConfig:
    format: str = "terminal"
    severity_threshold: str = "warning"


@dataclass
class ProjectConfig:
    c_standard: str = ""
    cpp_standard: str = ""


@dataclass
class AgentConfig:
    project: ProjectConfig = field(default_factory=ProjectConfig)
    analyzers: AnalyzersConfig = field(default_factory=AnalyzersConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    report: ReportConfig = field(default_factory=ReportConfig)

    @classmethod
    def load(cls, path: Path | None = None) -> AgentConfig:
        candidates = [
            path,
            Path.cwd() / "pair_agent.toml",
            Path.cwd() / "pyproject.toml",
            Path.home() / ".config" / "pair-agent" / "config.toml",
        ]

        for candidate in candidates:
            if candidate and candidate.exists():
                return cls._parse(candidate)

        return cls()

    @classmethod
    def _parse(cls, path: Path) -> AgentConfig:
        raw = tomllib.loads(path.read_text())

        if path.name == "pyproject.toml":
            raw = raw.get("tool", {}).get("pair-agent", {})

        cfg = cls()

        if "project" in raw:
            p = raw["project"]
            cfg.project.c_standard = p.get("c_standard", "")
            cfg.project.cpp_standard = p.get("cpp_standard", "")

        if "analyzers" in raw:
            a = raw["analyzers"]
            cfg.analyzers.enable = a.get("enable", cfg.analyzers.enable)

            if "static" in a:
                s = a["static"]
                cfg.analyzers.static.enable = s.get("enable", True)
                cfg.analyzers.static.tools = s.get("tools", cfg.analyzers.static.tools)

            if "security" in a:
                s = a["security"]
                cfg.analyzers.security.enable = s.get("enable", True)
                cfg.analyzers.security.tools = s.get("tools", cfg.analyzers.security.tools)

            if "dynamic" in a:
                d = a["dynamic"]
                cfg.analyzers.dynamic.enable = d.get("enable", False)
                cfg.analyzers.dynamic.tools = d.get("tools", cfg.analyzers.dynamic.tools)

        if "llm" in raw:
            l = raw["llm"]
            cfg.llm.provider = l.get("provider", cfg.llm.provider)
            cfg.llm.model = l.get("model", cfg.llm.model)
            cfg.llm.api_key = l.get("api_key", cfg.llm.api_key)
            cfg.llm.temperature = l.get("temperature", cfg.llm.temperature)
            cfg.llm.max_tokens = l.get("max_tokens", cfg.llm.max_tokens)

        if "report" in raw:
            r = raw["report"]
            cfg.report.format = r.get("format", cfg.report.format)
            cfg.report.severity_threshold = r.get("severity_threshold", cfg.report.severity_threshold)

        return cfg
