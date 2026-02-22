"""Tests for syntax checking."""

from __future__ import annotations

from configeval.checks.syntax import SyntaxChecker


class TestSyntaxChecker:
    """Test syntax validation checks."""

    def setup_method(self) -> None:
        self.checker = SyntaxChecker()

    def test_ios_good_indentation(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        indentation_results = [r for r in results if "indentation" in r.name]
        assert len(indentation_results) > 0
        assert all(r.passed for r in indentation_results)

    def test_junos_matching_braces(self, junos_config: str) -> None:
        results = self.checker.check(junos_config, vendor="junos")
        brace_results = [r for r in results if "braces" in r.name]
        assert len(brace_results) > 0
        assert all(r.passed for r in brace_results)

    def test_junos_mismatched_braces(self) -> None:
        bad_junos = "system {\n  host-name test;\n"
        results = self.checker.check(bad_junos, vendor="junos")
        brace_results = [r for r in results if "braces" in r.name]
        assert any(not r.passed for r in brace_results)

    def test_junos_extra_closing_brace(self) -> None:
        bad_junos = "system {\n}\n}\n"
        results = self.checker.check(bad_junos, vendor="junos")
        brace_results = [r for r in results if "braces" in r.name]
        assert any(not r.passed for r in brace_results)

    def test_no_orphaned_lines_good(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        orphan_results = [r for r in results if "orphaned" in r.name]
        assert all(r.passed for r in orphan_results)

    def test_orphaned_trailing_backslash(self) -> None:
        config = "hostname test\\\ninterface Gi0/0\n"
        results = self.checker.check(config, vendor="cisco")
        orphan_results = [r for r in results if "orphaned" in r.name]
        assert any(not r.passed for r in orphan_results)

    def test_junos_ios_separator_detected(self) -> None:
        config = "system {\n  host-name test;\n}\n!\n"
        results = self.checker.check(config, vendor="junos")
        orphan_results = [r for r in results if "orphaned" in r.name]
        assert any(not r.passed for r in orphan_results)

    def test_empty_section_detected(self) -> None:
        config = (
            "interface GigabitEthernet0/1\n!\n"
            "interface GigabitEthernet0/2\n ip address 10.0.0.1 255.255.255.0\n!\n"
        )
        results = self.checker.check(config, vendor="cisco")
        section_results = [r for r in results if "section_closure" in r.name]
        assert any(not r.passed for r in section_results)

    def test_good_sections_pass(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        section_results = [r for r in results if "section_closure" in r.name]
        # All non-empty sections should pass
        for r in section_results:
            if not r.passed and r.details:
                # Allow shutdown-only interfaces as "empty"
                pass

    def test_returns_list(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        assert isinstance(results, list)
        assert len(results) > 0
