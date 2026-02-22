"""Command-line interface for configeval."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import click

from configeval.evaluator import ConfigEvaluator
from configeval.reporters.json_report import JSONReporter
from configeval.reporters.markdown import MarkdownReporter
from configeval.reporters.text import TextReporter


@click.group()
@click.version_option(package_name="configeval")
def main() -> None:
    """configeval - Evaluate LLM-generated network configurations."""
    pass


@main.command()
@click.argument("config_file", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--vendor",
    type=click.Choice(["cisco", "junos"], case_sensitive=False),
    default="cisco",
    help="Configuration vendor/platform.",
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["text", "json", "md"], case_sensitive=False),
    default="text",
    help="Output format.",
)
@click.option(
    "--checks",
    multiple=True,
    type=click.Choice(
        ["syntax", "security", "completeness", "best_practice", "consistency"],
        case_sensitive=False,
    ),
    help="Enable specific check categories (default: all).",
)
@click.option("-v", "--verbose", is_flag=True, help="Enable verbose output.")
def check(
    config_file: Path,
    vendor: str,
    output_format: str,
    checks: tuple[str, ...],
    verbose: bool,
) -> None:
    """Evaluate a network configuration file."""
    if verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(name)s: %(message)s")

    config_text = config_file.read_text()

    enabled = list(checks) if checks else None
    evaluator = ConfigEvaluator(enabled_checks=enabled)
    result = evaluator.evaluate(config_text, vendor=vendor)

    if output_format == "json":
        reporter = JSONReporter()
    elif output_format == "md":
        reporter = MarkdownReporter()
    else:
        reporter = TextReporter()

    click.echo(reporter.render(result))

    if not result.passed:
        sys.exit(1)
