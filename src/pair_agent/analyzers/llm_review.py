from __future__ import annotations

import json
from pathlib import Path

from pair_agent.analyzers.base import Analyzer
from pair_agent.config import LLMConfig
from pair_agent.findings.models import Category, Finding, Location, Severity, Source
from pair_agent.llm.client import LLMClient
from pair_agent.llm.context_builder import build_project_context
from pair_agent.llm.prompts import (
    ARCHITECTURE_RESPONSE_SCHEMA,
    RESPONSE_SCHEMA,
    build_architecture_prompt,
    build_full_review_prompt,
)
from pair_agent.scanner.models import ProjectInfo

SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "error": Severity.ERROR,
    "warning": Severity.WARNING,
    "info": Severity.INFO,
    "style": Severity.STYLE,
}

CATEGORY_MAP = {
    "bug": Category.BUG,
    "security": Category.SECURITY,
    "architecture": Category.ARCHITECTURE,
    "performance": Category.PERFORMANCE,
    "code-quality": Category.CODE_QUALITY,
}


class LLMReviewAnalyzer(Analyzer):
    name = "llm-review"
    source = Source.LLM

    def __init__(self, llm_config: LLMConfig, feature: str | None = None) -> None:
        self.llm_config = llm_config
        self.feature = feature
        self._client: LLMClient | None = None

    def _tool_name(self) -> str:
        return "__llm__"

    def is_available(self) -> bool:
        try:
            api_key = self.llm_config.resolve_api_key()
            return bool(api_key)
        except Exception:
            return False

    def analyze(self, project: ProjectInfo) -> list[Finding]:
        if not self._client:
            self._client = LLMClient(self.llm_config)

        context = build_project_context(project, feature=self.feature)
        findings: list[Finding] = []

        if self.feature:
            arch_findings = self._run_architecture_review(context)
            findings.extend(arch_findings)

        general_findings = self._run_general_review(context)
        findings.extend(general_findings)

        return findings

    def _run_architecture_review(self, context: str) -> list[Finding]:
        if not self._client:
            return []

        system_prompt, user_prompt = build_architecture_prompt(
            self.feature or "", context
        )

        raw = self._client.chat(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_schema=ARCHITECTURE_RESPONSE_SCHEMA,
        )

        return self._parse_architecture_response(raw, context)

    def _run_general_review(self, context: str) -> list[Finding]:
        if not self._client:
            return []

        system_prompt, user_prompt = build_full_review_prompt(context)

        raw = self._client.chat(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_schema=RESPONSE_SCHEMA,
        )

        return self._parse_findings_response(raw)

    def _parse_findings_response(self, raw: str) -> list[Finding]:
        findings: list[Finding] = []

        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return findings

        for item in data.get("findings", []):
            severity = SEVERITY_MAP.get(item.get("severity", "warning"), Severity.WARNING)
            category = CATEGORY_MAP.get(item.get("category", "code-quality"), Category.CODE_QUALITY)

            file_path = Path(item.get("file", ""))
            if str(file_path) == "project":
                file_path = Path.cwd()

            finding = Finding(
                message=item.get("message", ""),
                severity=severity,
                category=category,
                source=self.source,
                location=Location(
                    file=file_path,
                    line=item.get("line", 0),
                ),
                code=item.get("code", "llm/general"),
                cwe_id=item.get("cwe_id", ""),
                suggestion=item.get("suggestion", ""),
            )
            findings.append(finding)

        return findings

    def _parse_architecture_response(self, raw: str, context: str) -> list[Finding]:
        findings: list[Finding] = []

        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return findings

        if not data.get("suitable", True):
            findings.append(
                Finding(
                    message=f"Architecture suitability: {data.get('summary', 'Not suitable')}",
                    severity=Severity.WARNING,
                    category=Category.ARCHITECTURE,
                    source=self.source,
                    location=Location(file=Path.cwd(), line=0),
                    code="llm/architecture-fit",
                    suggestion="\n".join(data.get("refactoring_needed", [])),
                )
            )

        for item in data.get("findings", []):
            severity = SEVERITY_MAP.get(item.get("severity", "warning"), Severity.WARNING)
            file_path = Path(item.get("file", ""))
            if str(file_path) == "project":
                file_path = Path.cwd()

            findings.append(
                Finding(
                    message=item.get("message", ""),
                    severity=severity,
                    category=Category.ARCHITECTURE,
                    source=self.source,
                    location=Location(
                        file=file_path,
                        line=item.get("line", 0),
                    ),
                    code=item.get("code", "llm/architecture"),
                    suggestion=item.get("suggestion", ""),
                )
            )

        return findings
