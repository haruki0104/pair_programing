from __future__ import annotations

import os
import shutil
import subprocess
import sys
from abc import ABC, abstractmethod
from pathlib import Path

from pair_agent.findings.models import Finding, Source
from pair_agent.scanner.models import ProjectInfo


def _resolve_tool(name: str) -> str | None:
    resolved = shutil.which(name)
    if resolved:
        return resolved

    venv_bin = Path(sys.executable).parent / name
    if venv_bin.exists() and os.access(str(venv_bin), os.X_OK):
        return str(venv_bin)

    return None


def _run_tool(cmd: list[str], timeout: int = 120) -> tuple[str, str, int]:
    resolved = _resolve_tool(cmd[0])
    if resolved:
        cmd = [resolved, *cmd[1:]]
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return result.stdout, result.stderr, result.returncode
    except FileNotFoundError:
        return "", f"Tool not found: {cmd[0]}", -1
    except subprocess.TimeoutExpired:
        return "", f"Tool timed out after {timeout}s: {cmd[0]}", -1


def _tool_output(stdout: str, stderr: str) -> str:
    combined = ""
    if stderr:
        combined += stderr
    if stdout:
        if combined:
            combined += "\n"
        combined += stdout
    return combined


def _tool_exists(name: str) -> bool:
    return _resolve_tool(name) is not None


class Analyzer(ABC):
    @property
    @abstractmethod
    def name(self) -> str:
        ...

    @property
    @abstractmethod
    def source(self) -> Source:
        ...

    def is_available(self) -> bool:
        return _tool_exists(self._tool_name())

    def _tool_path(self) -> str | None:
        return _resolve_tool(self._tool_name())

    @abstractmethod
    def _tool_name(self) -> str:
        ...

    @abstractmethod
    def analyze(self, project: ProjectInfo) -> list[Finding]:
        ...
