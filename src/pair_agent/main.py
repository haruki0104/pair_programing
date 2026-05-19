from __future__ import annotations

import sys
from pathlib import Path

import click

from pair_agent.analyzers.pipeline import run_analyzers
from pair_agent.config import AgentConfig
from pair_agent.reports.formatters import format_json, format_sarif, format_terminal
from pair_agent.scanner.project_scanner import scan_project


@click.group()
@click.option("--config", "-c", type=click.Path(exists=True), help="Path to pair_agent.toml")
@click.pass_context
def cli(ctx: click.Context, config: str | None) -> None:
    ctx.ensure_object(dict)
    cfg_path = Path(config) if config else None
    ctx.obj["config"] = AgentConfig.load(cfg_path)


@cli.command()
@click.argument("path", type=click.Path(exists=True), default=".")
@click.pass_context
def scan(ctx: click.Context, path: str) -> None:
    """Scan a C/C++ project and show an overview."""
    root = Path(path).resolve()
    project = scan_project(root)

    click.echo(f"Project:  {project.name}")
    click.echo(f"Root:     {project.root}")
    click.echo(f"Build:    {project.build_system.value}")
    click.echo(f"Language: {project.language.value}")
    click.echo(f"Files:    {project.file_count}")
    click.echo(f"Lines:    {project.total_lines:,}")
    if project.c_standard:
        click.echo(f"C std:    {project.c_standard}")
    if project.cpp_standard:
        click.echo(f"C++ std:  {project.cpp_standard}")
    click.echo("")
    click.echo("Source files:")
    for sf in project.source_files:
        click.echo(f"  {sf.language.value:4s}  {sf.path.relative_to(project.root)}  ({sf.lines} lines)")


@cli.command()
@click.argument("path", type=click.Path(exists=True), default=".")
@click.option("--feature", "-f", help="Feature description for architecture review")
@click.option("--format", "-F", "output_format", type=click.Choice(["terminal", "json", "sarif"]), default=None)
@click.pass_context
def review(ctx: click.Context, path: str, feature: str | None, output_format: str | None) -> None:
    """Run full analysis on a C/C++ project."""
    root = Path(path).resolve()
    cfg: AgentConfig = ctx.obj["config"]
    fmt = output_format or cfg.report.format

    if fmt == "terminal":
        click.echo(f"Reviewing {root.name}...")
        click.echo(f"Analyzers: {', '.join(cfg.analyzers.enable)}")
        if feature:
            click.echo(f"Feature:   {feature}")
        click.echo("")

    project = scan_project(root)

    if fmt == "terminal":
        click.echo(f"Found {project.file_count} source files ({project.total_lines:,} lines)")
        click.echo("")

    report = run_analyzers(project, cfg, feature=feature)

    fmt = output_format or cfg.report.format
    if fmt == "json":
        click.echo(format_json(report))
    elif fmt == "sarif":
        import sys
        sys.stdout.write(format_sarif(report))
        sys.stdout.write("\n")
    else:
        click.echo(format_terminal(report))


@cli.command()
@click.argument("path", type=click.Path(exists=True), default=".")
@click.pass_context
def init(ctx: click.Context, path: str) -> None:
    """Create a pair_agent.toml in the project root."""
    root = Path(path).resolve()
    dst = root / "pair_agent.toml"
    if dst.exists():
        click.echo(f"pair_agent.toml already exists at {dst}")
        return

    template = """# Pair Agent configuration for {}
[project]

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
format = "terminal"
severity_threshold = "warning"
""".format(root.name)
    dst.write_text(template)
    click.echo(f"Created {dst}")


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
