"""Tests for the CLI interface."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from configeval.cli import main


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture
def good_config_file(good_cisco_config: str, tmp_path: Path) -> Path:
    f = tmp_path / "good.cfg"
    f.write_text(good_cisco_config)
    return f


@pytest.fixture
def bad_config_file(bad_cisco_config: str, tmp_path: Path) -> Path:
    f = tmp_path / "bad.cfg"
    f.write_text(bad_cisco_config)
    return f


class TestCLI:
    def test_help(self, runner: CliRunner) -> None:
        result = runner.invoke(main, ["--help"])
        assert result.exit_code == 0
        assert "configeval" in result.output.lower() or "evaluate" in result.output.lower()

    def test_check_help(self, runner: CliRunner) -> None:
        result = runner.invoke(main, ["check", "--help"])
        assert result.exit_code == 0
        assert "--vendor" in result.output
        assert "--format" in result.output

    def test_check_good_config_text(self, runner: CliRunner, good_config_file: Path) -> None:
        result = runner.invoke(main, ["check", str(good_config_file)])
        assert result.exit_code == 0
        assert "Score:" in result.output
        assert "PASS" in result.output

    def test_check_bad_config_fails(self, runner: CliRunner, bad_config_file: Path) -> None:
        result = runner.invoke(main, ["check", str(bad_config_file)])
        assert result.exit_code == 1  # Non-zero for failing configs

    def test_check_json_format(self, runner: CliRunner, good_config_file: Path) -> None:
        result = runner.invoke(main, ["check", str(good_config_file), "--format", "json"])
        assert result.exit_code == 0
        import json
        data = json.loads(result.output)
        assert "score" in data

    def test_check_md_format(self, runner: CliRunner, good_config_file: Path) -> None:
        result = runner.invoke(main, ["check", str(good_config_file), "--format", "md"])
        assert result.exit_code == 0
        assert "# Configuration Evaluation Report" in result.output

    def test_check_specific_checks(self, runner: CliRunner, good_config_file: Path) -> None:
        result = runner.invoke(main, [
            "check", str(good_config_file), "--checks", "security"
        ])
        assert result.exit_code == 0

    def test_check_nonexistent_file(self, runner: CliRunner) -> None:
        result = runner.invoke(main, ["check", "/nonexistent/file.cfg"])
        assert result.exit_code != 0

    def test_check_verbose(self, runner: CliRunner, good_config_file: Path) -> None:
        result = runner.invoke(main, ["check", str(good_config_file), "-v"])
        assert result.exit_code == 0

    def test_check_junos_vendor(self, runner: CliRunner, tmp_path: Path, junos_config: str) -> None:
        f = tmp_path / "junos.cfg"
        f.write_text(junos_config)
        result = runner.invoke(main, ["check", str(f), "--vendor", "junos"])
        assert result.exit_code == 0
