# Pair Agent — C/C++ Code Review Agent

A **pair programming agent** for C and C++ projects that combines static analysis tools, security scanners, and LLM-powered code review to find bugs, security vulnerabilities, architecture issues, and code quality problems.

## Features

- **Multi-tool static analysis** — cppcheck, clang-tidy, Clang Static Analyzer
- **Security scanning** — FlawFinder, CodeQL (when available)
- **Dynamic analysis** — Valgrind, sanitizers (when available)
- **LLM-powered review** — OpenAI GPT analyzes architecture fit, logic bugs, and design issues
- **Three output formats** — terminal (color-coded), JSON, SARIF
- **VS Code integration** — LSP server + extension with inline diagnostics
- **Watch mode** — re-analyze on file changes
- **Configurable** — per-project `pair_agent.toml`

## Installation

```bash
# Install from source
git clone <repo-url> && cd pair_programming_agent_ws
pip install -e ".[dev]"

# Install static analysis tools (Ubuntu/Debian)
sudo apt install cppcheck clang-tidy clang

# Install security tools
pip install flawfinder
# CodeQL: https://github.com/github/codeql-cli-binaries/releases
```

Set your OpenAI API key for LLM-powered review:

```bash
export OPENAI_API_KEY="sk-..."
# or add to pair_agent.toml under [llm]
```

## Usage

```bash
# Scan a project
pair-agent scan path/to/project

# Full code review
pair-agent review path/to/project

# Review with architecture analysis for a new feature
pair-agent review path/to/project --feature "Add WebSocket support"

# Structured output
pair-agent review path/to/project --format json
pair-agent review path/to/project --format sarif

# Generate a config file
pair-agent init path/to/project
```

## Configuration

Create a `pair_agent.toml` in your project root:

```toml
[project]
c_standard = "c17"
cpp_standard = "c++20"

[analyzers]
enable = ["static", "security", "architecture", "quality"]

[analyzers.static]
tools = ["cppcheck", "clang-tidy", "clang-analyzer"]

[analyzers.security]
tools = ["flawfinder", "codeql"]

[llm]
provider = "openai"
model = "gpt-4o"
# Set OPENAI_API_KEY env var or add api_key here

[report]
format = "terminal"       # terminal, json, sarif
severity_threshold = "warning"  # info, warning, error, critical
```

## VS Code Extension

```bash
cd extensions/vscode
npm install
npm run compile
```

Then press `F5` in VS Code to launch the Extension Development Host. Commands:

- `Pair Agent: Review Current File`
- `Pair Agent: Review Full Project`
- `Pair Agent: Review Architecture...`

Diagnostics appear inline on file save.

## Architecture

```
CLI / VS Code Extension
        │
        ▼
  ┌─────────────────┐
  │ Analyzer Pipeline │
  │ (parallel via     │
  │  ThreadPool)      │
  ├──────────────────┤
  │ ┌──────────────┐ │
  │ │  cppcheck    │ │
  │ │  clang-tidy  │ │
  │ │  clang-analyze│ │
  │ │  FlawFinder  │ │
  │ │  CodeQL      │ │
  │ │  Valgrind    │ │
  │ │  LLM (GPT)   │ │
  │ └──────────────┘ │
  └────────┬─────────┘
           ▼
  ┌─────────────────┐
  │  Dedup + Filter │
  │  by severity    │
  └────────┬─────────┘
           ▼
  ┌─────────────────┐
  │   Formatter     │
  │ Terminal / JSON │
  │ / SARIF         │
  └─────────────────┘
```

## Tools

| Tool | Detects | Requires |
|---|---|---|
| cppcheck | Unused variables, dead code, style issues | `apt install cppcheck` |
| clang-tidy | Security issues (CWE-119), modern C++ suggestions, bugs | `apt install clang-tidy` |
| Clang Static Analyzer | Path-sensitive bugs, null dereferences | `apt install clang` |
| FlawFinder | Buffer overflows, banned functions (CWE-120) | `pip install flawfinder` |
| CodeQL | Deep semantic security analysis | CodeQL CLI |
| Valgrind | Memory leaks, undefined behavior | `apt install valgrind` |
| LLM (GPT) | Architecture fit, logic bugs, design issues | OpenAI API key |

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
PYTHONPATH="" pytest tests/ -v
```

## License

MIT
