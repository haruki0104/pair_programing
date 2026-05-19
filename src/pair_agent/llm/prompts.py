from __future__ import annotations

SYSTEM_PROMPT = """\
You are a senior C/C++ engineer performing a code review.
Analyze the provided project context and source code for:

1. **Bugs** — null pointer dereferences, use-after-free, buffer overflows,
   integer overflows, undefined behavior, race conditions, logic errors.
2. **Security vulnerabilities** — OWASP Top 10 for C/C++: injection flaws,
   buffer overflows, format string bugs, insecure API usage, hardcoded credentials.
3. **Architecture issues** — inappropriate design patterns, tight coupling,
   poor separation of concerns, framework misuse, scalability problems.
4. **Performance issues** — unnecessary copies, inefficient data structures,
   cache-unfriendly patterns, missing move semantics, N+1 problems.
5. **Code quality** — violations of modern C++ best practices (C++17/20),
   readability issues, anti-patterns, missing const/noexcept.

Respond ONLY with a JSON object matching this schema:
{
  "findings": [
    {
      "message": "Clear description of the issue",
      "severity": "critical" | "error" | "warning" | "info" | "style",
      "category": "bug" | "security" | "architecture" | "performance" | "code-quality",
      "file": "relative/path/to/file.cpp",
      "line": <integer line number or 0>,
      "code": "short-identifier-like-bug-null-deref",
      "cwe_id": "CWE-XXX or empty string",
      "suggestion": "How to fix or improve this"
    }
  ]
}

IMPORTANT:
- Only report real issues you are confident about. Do NOT make up issues.
- If a finding applies to the whole project, set file to "project" and line to 0.
- Be specific about file paths and line numbers when possible.
- Provide actionable suggestions.
"""


ARCHITECTURE_SYSTEM_PROMPT = """\
You are a senior C/C++ software architect reviewing whether a project's \
architecture appropriately supports a proposed feature.

Evaluate:
- Does the current module/class structure support the feature?
- Would the feature require significant refactoring?
- Are there better architectural patterns for this feature?
- Are there missing abstractions or excessive coupling?

Respond ONLY with a JSON object matching this schema:
{
  "suitable": true | false,
  "confidence": "high" | "medium" | "low",
  "summary": "One-sentence assessment",
  "findings": [
    {
      "message": "Description of architectural issue or recommendation",
      "severity": "error" | "warning" | "info",
      "category": "architecture",
      "file": "relative/path or 'project'",
      "line": <integer>,
      "code": "arch-identifier",
      "suggestion": "Recommendation for improvement"
    }
  ],
  "refactoring_needed": ["list of specific refactoring steps if any"]
}
"""


def build_architecture_prompt(feature: str, context: str) -> tuple[str, str]:
    user_prompt = f"""\
Proposed feature: {feature}

Project context:
{context}

Evaluate whether the project's architecture supports adding this feature. \
Be specific about what would need to change.
"""
    return ARCHITECTURE_SYSTEM_PROMPT, user_prompt


def build_full_review_prompt(context: str) -> tuple[str, str]:
    user_prompt = f"""\
Review the following C/C++ project for bugs, security issues, \
architecture problems, performance issues, and code quality concerns.

{context}

Focus on issues that static analysis tools might miss, such as:
- Logical errors and race conditions
- Architecture and design problems
- Subtle undefined behavior
- API misuse patterns
- Maintainability concerns
"""
    return SYSTEM_PROMPT, user_prompt


def build_bug_finding_prompt(context: str, changed_files: list[str]) -> tuple[str, str]:
    user_prompt = f"""\
Review these recently changed files for bugs and logical errors:

Changed files: {', '.join(changed_files)}

{context}

Focus especially on the changed code for logic errors, edge cases, \
undefined behavior, null dereferences, and resource leaks.
"""
    return SYSTEM_PROMPT, user_prompt


RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "message": {"type": "string"},
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "error", "warning", "info", "style"],
                    },
                    "category": {
                        "type": "string",
                        "enum": ["bug", "security", "architecture", "performance", "code-quality"],
                    },
                    "file": {"type": "string"},
                    "line": {"type": "integer"},
                    "code": {"type": "string"},
                    "cwe_id": {"type": "string"},
                    "suggestion": {"type": "string"},
                },
                "required": ["message", "severity", "category", "file", "line"],
            },
        }
    },
    "required": ["findings"],
}

ARCHITECTURE_RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "suitable": {"type": "boolean"},
        "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
        "summary": {"type": "string"},
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "message": {"type": "string"},
                    "severity": {"type": "string", "enum": ["error", "warning", "info"]},
                    "category": {"type": "string"},
                    "file": {"type": "string"},
                    "line": {"type": "integer"},
                    "code": {"type": "string"},
                    "suggestion": {"type": "string"},
                },
                "required": ["message", "severity", "category"],
            },
        },
        "refactoring_needed": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["suitable", "confidence", "summary", "findings"],
}
