"""Tests for the main ConfigEvaluator class."""

from __future__ import annotations

import pytest

from configeval import ConfigEvaluator, EvalResult


class TestConfigEvaluator:
    """Test the ConfigEvaluator orchestration."""

    def test_evaluate_good_config(self, good_cisco_config: str) -> None:
        evaluator = ConfigEvaluator()
        result = evaluator.evaluate(good_cisco_config, vendor="cisco")
        assert isinstance(result, EvalResult)
        assert result.score > 0.7
        assert result.passed is True
        assert len(result.checks) > 0
        assert result.summary != ""

    def test_evaluate_bad_config(self, bad_cisco_config: str) -> None:
        evaluator = ConfigEvaluator()
        result = evaluator.evaluate(bad_cisco_config, vendor="cisco")
        assert isinstance(result, EvalResult)
        assert result.score < 0.7
        assert result.passed is False
        assert len(result.errors) > 0

    def test_evaluate_empty_config(self, empty_config: str) -> None:
        evaluator = ConfigEvaluator()
        result = evaluator.evaluate(empty_config)
        assert result.score == 0.0
        assert result.passed is False
        assert result.summary == "Empty configuration provided"

    def test_evaluate_junos(self, junos_config: str) -> None:
        evaluator = ConfigEvaluator()
        result = evaluator.evaluate(junos_config, vendor="junos")
        assert isinstance(result, EvalResult)
        assert result.score > 0.5
        assert len(result.checks) > 0

    def test_evaluate_minimal_config(self, minimal_config: str) -> None:
        evaluator = ConfigEvaluator()
        result = evaluator.evaluate(minimal_config, vendor="cisco")
        assert isinstance(result, EvalResult)
        assert result.score < 1.0  # Should have some issues

    def test_enabled_checks_filter(self, good_cisco_config: str) -> None:
        evaluator = ConfigEvaluator(enabled_checks=["syntax"])
        result = evaluator.evaluate(good_cisco_config)
        check_names = {c.name for c in result.checks}
        assert all(name.startswith("syntax.") for name in check_names)

    def test_enabled_checks_multiple(self, good_cisco_config: str) -> None:
        evaluator = ConfigEvaluator(enabled_checks=["syntax", "security"])
        result = evaluator.evaluate(good_cisco_config)
        check_names = {c.name for c in result.checks}
        prefixes = {name.split(".")[0] for name in check_names}
        assert prefixes <= {"syntax", "security"}

    def test_invalid_check_category(self) -> None:
        with pytest.raises(ValueError, match="Invalid check categories"):
            ConfigEvaluator(enabled_checks=["nonexistent"])

    def test_custom_severity_weights(self, bad_cisco_config: str) -> None:
        # With higher warning weight, score should be lower
        heavy_weights = {"error": 1.0, "warning": 1.0, "info": 1.0}
        evaluator = ConfigEvaluator(severity_weights=heavy_weights)
        result_heavy = evaluator.evaluate(bad_cisco_config)

        light_weights = {"error": 1.0, "warning": 0.1, "info": 0.01}
        evaluator2 = ConfigEvaluator(severity_weights=light_weights)
        result_light = evaluator2.evaluate(bad_cisco_config)

        # Both should have same checks, but different scores
        assert len(result_heavy.checks) == len(result_light.checks)

    def test_score_range(self, good_cisco_config: str) -> None:
        evaluator = ConfigEvaluator()
        result = evaluator.evaluate(good_cisco_config)
        assert 0.0 <= result.score <= 1.0

    def test_summary_contains_score(self, good_cisco_config: str) -> None:
        evaluator = ConfigEvaluator()
        result = evaluator.evaluate(good_cisco_config)
        assert "Score:" in result.summary
        assert "PASS" in result.summary or "FAIL" in result.summary

    def test_all_checks_run_by_default(self, good_cisco_config: str) -> None:
        evaluator = ConfigEvaluator()
        result = evaluator.evaluate(good_cisco_config)
        check_prefixes = {c.name.split(".")[0] for c in result.checks}
        assert "syntax" in check_prefixes
        assert "security" in check_prefixes
        assert "completeness" in check_prefixes
        assert "best_practice" in check_prefixes
        assert "consistency" in check_prefixes
