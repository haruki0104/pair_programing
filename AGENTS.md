# Pair Agent — Development Guide

## Commands

```bash
# Install in editable mode
pip install -e ".[dev]"

# Run all tests
PYTHONPATH="" pytest tests/ -v

# Run single test file
PYTHONPATH="" pytest tests/test_scanner/test_project_scanner.py -v

# Run CLI
pair-agent scan tests/fixtures/sample_project
pair-agent review tests/fixtures/sample_project
pair-agent review tests/fixtures/sample_project --format json
pair-agent review tests/fixtures/sample_project --format sarif
pair-agent review tests/fixtures/sample_project --feature "Add TLS support"
pair-agent init new-project/

# LSP server (start and send a test message)
python -m pair_agent_lsp.server

# LSP server test
python -c "
import json, sys
init = json.dumps({'jsonrpc':'2.0','id':1,'method':'initialize','params':{'processId':None,'capabilities':{},'rootUri':'file:///tmp','workspaceFolders':None}})
data = init.encode()
sys.stdout.buffer.write(f'Content-Length: {len(data)}\r\n\r\n'.encode())
sys.stdout.buffer.write(data)
sys.stdout.buffer.flush()
" | timeout 5 python -m pair_agent_lsp.server

# Run full end-to-end test
python -c "
from pathlib import Path
from pair_agent.analyzers.pipeline import run_analyzers
from pair_agent.config import AgentConfig
from pair_agent.scanner.project_scanner import scan_project
project = scan_project(Path('tests/fixtures/sample_project'))
cfg = AgentConfig()
cfg.analyzers.enable = ['static', 'security']
report = run_analyzers(project, cfg)
print(f'Findings: {report.summary}')
"

# Build VS Code extension
cd extensions/vscode
npm install
npm run compile
```

## Project Structure

```
src/pair_agent/
├── main.py                    # CLI entry point (Click)
├── config.py                  # TOML config loader
├── scanner/
│   ├── models.py              # ProjectInfo, SourceFile, BuildSystem enums
│   └── project_scanner.py     # File tree walker, build system detector
├── analyzers/
│   ├── base.py                # Abstract Analyzer base class + subprocess utils
│   ├── static_analysis.py     # CppcheckAnalyzer, ClangTidyAnalyzer, ClangStaticAnalyzer
│   ├── security.py            # FlawFinderAnalyzer, CodeQLAnalyzer
│   ├── dynamic_analysis.py    # ValgrindAnalyzer, SanitizerAnalyzer
│   ├── llm_review.py          # LLMReviewAnalyzer
│   └── pipeline.py            # Orchestrator: runs all analyzers in parallel
├── llm/
│   ├── client.py              # OpenAI client wrapper
│   ├── prompts.py             # Prompt templates + response schemas
│   └── context_builder.py     # Builds project context for LLM
├── findings/
│   └── models.py              # Finding, Severity, Category, Source, AnalysisReport
└── reports/
    └── formatters.py          # Terminal, JSON, SARIF formatters
```

## Test Layout

```
tests/
├── conftest.py                # Shared fixtures
├── test_scanner/              # Scanner tests
├── test_analyzers/            # Parser + pipeline tests
├── test_findings/             # Data model tests
├── test_config/               # Config loader tests
├── test_reports/              # Formatter tests
├── test_llm/                  # LLM client + context builder tests
├── test_lsp/                  # LSP server tests
└── fixtures/sample_project/   # Small C++ project for testing
```

## Architecture

- **Analyzers** are subclasses of `Analyzer` base class
- `run_analyzers()` in `pipeline.py` collects all enabled analyzers and runs them in parallel via `ThreadPoolExecutor`
- Findings are deduplicated keyed off `file:line:code`
- Results filtered by severity threshold from config
- LLM analyzer uses structured JSON output from GPT
- LSP server uses pygls 2.x with lsprotocol types
