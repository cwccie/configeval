"""Consistency checks for network configurations."""

from __future__ import annotations

import logging
import re
from typing import List, Set

from configeval.result import CheckResult

logger = logging.getLogger(__name__)


class ConsistencyChecker:
    """Checks internal consistency of configuration references."""

    def check(self, config_text: str, vendor: str = "cisco") -> List[CheckResult]:
        """Run all consistency checks."""
        results: List[CheckResult] = []
        results.append(self._check_acl_references(config_text, vendor))
        results.append(self._check_route_map_references(config_text, vendor))
        results.append(self._check_vlan_references(config_text, vendor))
        return results

    def _check_acl_references(self, config_text: str, vendor: str) -> CheckResult:
        """Check that referenced ACLs actually exist in the config."""
        if vendor.lower() == "junos":
            # JunOS uses firewall filters
            defined_filters: Set[str] = set()
            for match in re.finditer(
                r'filter\s+(\S+)\s*\{', config_text, re.IGNORECASE
            ):
                defined_filters.add(match.group(1))

            referenced_filters: Set[str] = set()
            for match in re.finditer(
                r'(?:input|output)\s+(\S+)', config_text, re.IGNORECASE
            ):
                name = match.group(1)
                # Exclude common non-filter keywords
                if name not in ("rate-limit",):
                    referenced_filters.add(name)

            missing = referenced_filters - defined_filters
        else:
            # IOS ACLs
            defined_acls: Set[str] = set()

            # Named ACLs
            for match in re.finditer(
                r'ip\s+access-list\s+(?:standard|extended)\s+(\S+)',
                config_text,
                re.IGNORECASE,
            ):
                defined_acls.add(match.group(1))

            # Numbered ACLs
            for match in re.finditer(
                r'^access-list\s+(\d+)',
                config_text,
                re.IGNORECASE | re.MULTILINE,
            ):
                defined_acls.add(match.group(1))

            # Find references to ACLs
            referenced_acls: Set[str] = set()

            # access-class references
            for match in re.finditer(
                r'access-class\s+(\S+)',
                config_text,
                re.IGNORECASE,
            ):
                referenced_acls.add(match.group(1))

            # access-group references
            for match in re.finditer(
                r'(?:ip\s+)?access-group\s+(\S+)',
                config_text,
                re.IGNORECASE,
            ):
                referenced_acls.add(match.group(1))

            # distribute-list references
            for match in re.finditer(
                r'distribute-list\s+(\S+)',
                config_text,
                re.IGNORECASE,
            ):
                referenced_acls.add(match.group(1))

            # match access-group in route-maps
            for match in re.finditer(
                r'match\s+ip\s+address\s+(\S+)',
                config_text,
                re.IGNORECASE,
            ):
                val = match.group(1)
                if val != "prefix-list":
                    referenced_acls.add(val)

            missing = referenced_acls - defined_acls

        if missing:
            return CheckResult(
                name="consistency.acl_references",
                passed=False,
                severity="error",
                message=f"Referenced but undefined ACL(s): {', '.join(sorted(missing))}",
                details={"missing_acls": sorted(missing)},
            )

        return CheckResult(
            name="consistency.acl_references",
            passed=True,
            severity="error",
            message="All referenced ACLs are defined",
        )

    def _check_route_map_references(self, config_text: str, vendor: str) -> CheckResult:
        """Check that route-maps reference valid prefix-lists."""
        if vendor.lower() == "junos":
            # JunOS uses policy-statement and prefix-list
            defined_prefix_lists: Set[str] = set()
            for match in re.finditer(
                r'prefix-list\s+(\S+)\s*\{',
                config_text,
                re.IGNORECASE,
            ):
                defined_prefix_lists.add(match.group(1))

            referenced: Set[str] = set()
            for match in re.finditer(
                r'prefix-list-filter\s+(\S+)',
                config_text,
                re.IGNORECASE,
            ):
                referenced.add(match.group(1))

            missing = referenced - defined_prefix_lists
        else:
            # IOS prefix-lists
            defined_prefix_lists = set()
            for match in re.finditer(
                r'ip\s+prefix-list\s+(\S+)',
                config_text,
                re.IGNORECASE,
            ):
                defined_prefix_lists.add(match.group(1))

            # References in route-maps
            referenced = set()
            for match in re.finditer(
                r'match\s+ip\s+address\s+prefix-list\s+(\S+)',
                config_text,
                re.IGNORECASE,
            ):
                referenced.add(match.group(1))

            missing = referenced - defined_prefix_lists

        if missing:
            return CheckResult(
                name="consistency.route_map_references",
                passed=False,
                severity="error",
                message=f"Referenced but undefined prefix-list(s): {', '.join(sorted(missing))}",
                details={"missing_prefix_lists": sorted(missing)},
            )

        return CheckResult(
            name="consistency.route_map_references",
            passed=True,
            severity="error",
            message="All route-map prefix-list references are valid",
        )

    def _check_vlan_references(self, config_text: str, vendor: str) -> CheckResult:
        """Check that interfaces reference defined VLANs."""
        if vendor.lower() == "junos":
            return CheckResult(
                name="consistency.vlan_references",
                passed=True,
                severity="warning",
                message="JunOS VLAN consistency check not implemented",
            )

        # Find defined VLANs (lines starting with "vlan <id>")
        defined_vlans: Set[int] = set()
        for match in re.finditer(
            r'^vlan\s+(\d+)',
            config_text,
            re.IGNORECASE | re.MULTILINE,
        ):
            defined_vlans.add(int(match.group(1)))

        # If no VLANs defined, assume all are allowed (L3 only config)
        if not defined_vlans:
            return CheckResult(
                name="consistency.vlan_references",
                passed=True,
                severity="warning",
                message="No VLAN definitions found (possibly L3-only config)",
            )

        # Find VLAN references in interfaces
        referenced_vlans: Set[int] = set()
        for match in re.finditer(
            r'(?:switchport\s+access\s+vlan|switchport\s+trunk\s+native\s+vlan)\s+(\d+)',
            config_text,
            re.IGNORECASE,
        ):
            referenced_vlans.add(int(match.group(1)))

        # Allowed VLANs on trunks
        for match in re.finditer(
            r'switchport\s+trunk\s+allowed\s+vlan\s+([\d,\-\s]+)',
            config_text,
            re.IGNORECASE,
        ):
            vlan_str = match.group(1).strip()
            for part in vlan_str.split(","):
                part = part.strip()
                if "-" in part:
                    try:
                        start, end = part.split("-", 1)
                        for v in range(int(start.strip()), int(end.strip()) + 1):
                            referenced_vlans.add(v)
                    except ValueError:
                        pass
                else:
                    try:
                        referenced_vlans.add(int(part))
                    except ValueError:
                        pass

        # VLAN 1 is always implicitly defined
        referenced_vlans.discard(1)

        missing = referenced_vlans - defined_vlans
        if missing:
            vlan_list = ', '.join(str(v) for v in sorted(missing))
            return CheckResult(
                name="consistency.vlan_references",
                passed=False,
                severity="warning",
                message=f"Referenced but undefined VLAN(s): {vlan_list}",
                details={"missing_vlans": sorted(missing)},
            )

        return CheckResult(
            name="consistency.vlan_references",
            passed=True,
            severity="warning",
            message="All referenced VLANs are defined",
        )
