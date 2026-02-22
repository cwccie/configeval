"""Tests for consistency checks."""

from __future__ import annotations

from configeval.checks.consistency import ConsistencyChecker


class TestConsistencyChecker:
    """Test cross-reference validation."""

    def setup_method(self) -> None:
        self.checker = ConsistencyChecker()

    def test_good_config_acl_consistency(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        acl_results = [r for r in results if "acl_references" in r.name]
        assert any(r.passed for r in acl_results)

    def test_acl_mismatch_detected(self, config_with_acl_mismatch: str) -> None:
        results = self.checker.check(config_with_acl_mismatch, vendor="cisco")
        acl_results = [r for r in results if "acl_references" in r.name]
        assert any(not r.passed for r in acl_results)
        failed = [r for r in acl_results if not r.passed]
        assert failed[0].details is not None
        missing = failed[0].details["missing_acls"]
        assert "FAKE-ACL" in missing
        assert "GHOST-ACL" in missing

    def test_prefix_list_mismatch_detected(self, config_with_prefix_list_mismatch: str) -> None:
        results = self.checker.check(config_with_prefix_list_mismatch, vendor="cisco")
        pl_results = [r for r in results if "route_map_references" in r.name]
        assert any(not r.passed for r in pl_results)
        failed = [r for r in pl_results if not r.passed]
        assert "MISSING-LIST" in failed[0].details["missing_prefix_lists"]

    def test_good_config_prefix_lists(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        pl_results = [r for r in results if "route_map_references" in r.name]
        assert any(r.passed for r in pl_results)

    def test_vlan_mismatch_detected(self, config_with_vlans: str) -> None:
        results = self.checker.check(config_with_vlans, vendor="cisco")
        vlan_results = [r for r in results if "vlan_references" in r.name]
        assert any(not r.passed for r in vlan_results)
        failed = [r for r in vlan_results if not r.passed]
        assert 30 in failed[0].details["missing_vlans"]

    def test_good_config_vlans(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        vlan_results = [r for r in results if "vlan_references" in r.name]
        assert any(r.passed for r in vlan_results)

    def test_no_vlans_defined_passes(self, minimal_config: str) -> None:
        results = self.checker.check(minimal_config, vendor="cisco")
        vlan_results = [r for r in results if "vlan_references" in r.name]
        assert all(r.passed for r in vlan_results)

    def test_returns_three_checks(self, good_cisco_config: str) -> None:
        results = self.checker.check(good_cisco_config, vendor="cisco")
        assert len(results) == 3

    def test_junos_vlan_check_skipped(self, junos_config: str) -> None:
        results = self.checker.check(junos_config, vendor="junos")
        vlan_results = [r for r in results if "vlan_references" in r.name]
        assert all(r.passed for r in vlan_results)
