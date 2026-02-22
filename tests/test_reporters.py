"""Tests for report output formats."""

from __future__ import annotations

import json

import pytest

from configeval import ConfigEvaluator
from configeval.reporters.json_report import JSONReporter
from configeval.reporters.markdown import MarkdownReporter
from configeval.reporters.text import TextReporter


@pytest.fixture
def eval_result(good_cisco_config: str):
    evaluator = ConfigEvaluator()
    return evaluator.evaluate(good_cisco_config)


@pytest.fixture
def failing_result(bad_cisco_config: str):
    evaluator = ConfigEvaluator()
    return evaluator.evaluate(bad_cisco_config)


class TestTextReporter:
    def test_render_returns_string(self, eval_result) -> None:
        reporter = TextReporter()
        output = reporter.render(eval_result)
        assert isinstance(output, str)
        assert len(output) > 0

    def test_render_contains_score(self, eval_result) -> None:
        reporter = TextReporter()
        output = reporter.render(eval_result)
        assert "Score:" in output

    def test_render_contains_pass(self, eval_result) -> None:
        reporter = TextReporter()
        output = reporter.render(eval_result)
        assert "PASS" in output

    def test_render_failing_contains_fail(self, failing_result) -> None:
        reporter = TextReporter()
        output = reporter.render(failing_result)
        assert "FAIL" in output

    def test_render_failing_shows_errors(self, failing_result) -> None:
        reporter = TextReporter()
        output = reporter.render(failing_result)
        assert "ERRORS:" in output


class TestJSONReporter:
    def test_render_valid_json(self, eval_result) -> None:
        reporter = JSONReporter()
        output = reporter.render(eval_result)
        data = json.loads(output)
        assert "score" in data
        assert "passed" in data
        assert "checks" in data

    def test_render_dict(self, eval_result) -> None:
        reporter = JSONReporter()
        data = reporter.render_dict(eval_result)
        assert isinstance(data, dict)
        assert "score" in data
        assert isinstance(data["checks"], list)

    def test_json_score_is_float(self, eval_result) -> None:
        reporter = JSONReporter()
        data = json.loads(reporter.render(eval_result))
        assert isinstance(data["score"], float)

    def test_json_checks_have_fields(self, eval_result) -> None:
        reporter = JSONReporter()
        data = json.loads(reporter.render(eval_result))
        for check in data["checks"]:
            assert "name" in check
            assert "passed" in check
            assert "severity" in check
            assert "message" in check

    def test_json_error_count(self, failing_result) -> None:
        reporter = JSONReporter()
        data = json.loads(reporter.render(failing_result))
        assert data["errors"] > 0


class TestMarkdownReporter:
    def test_render_returns_string(self, eval_result) -> None:
        reporter = MarkdownReporter()
        output = reporter.render(eval_result)
        assert isinstance(output, str)

    def test_render_has_heading(self, eval_result) -> None:
        reporter = MarkdownReporter()
        output = reporter.render(eval_result)
        assert "# Configuration Evaluation Report" in output

    def test_render_has_table(self, eval_result) -> None:
        reporter = MarkdownReporter()
        output = reporter.render(eval_result)
        assert "| Status |" in output

    def test_render_failing_has_errors_section(self, failing_result) -> None:
        reporter = MarkdownReporter()
        output = reporter.render(failing_result)
        assert "## Errors" in output

    def test_render_has_score(self, eval_result) -> None:
        reporter = MarkdownReporter()
        output = reporter.render(eval_result)
        assert "**Score:**" in output
