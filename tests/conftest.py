"""Shared test fixtures with sample network configurations."""

from __future__ import annotations

import pytest


@pytest.fixture
def good_cisco_config() -> str:
    """A well-configured Cisco IOS config with best practices."""
    return """\
!
hostname CORE-RTR-01
!
service password-encryption
!
aaa new-model
aaa authentication login default local
aaa authorization exec default local
!
enable secret 5 $1$abc$hashedpassword
!
username admin privilege 15 secret 5 $1$xyz$anotherhash
!
ip ssh version 2
ip ssh time-out 60
ip ssh authentication-retries 3
crypto key generate rsa modulus 2048
!
ntp server 10.0.0.1
ntp server 10.0.0.2
!
logging buffered 32768
logging host 10.0.0.10
logging trap informational
!
banner motd ^
Authorized access only. All activity is monitored and logged.
^
!
ip access-list extended VTY-ACCESS
 permit ip 10.0.0.0 0.0.0.255 any
 deny ip any any log
!
ip access-list extended OUTSIDE-IN
 permit tcp any host 10.0.1.1 eq 443
 deny ip any any log
!
ip prefix-list ROUTES-OUT seq 10 permit 10.0.0.0/8 le 24
!
route-map BGP-EXPORT permit 10
 match ip address prefix-list ROUTES-OUT
!
vlan 10
 name MANAGEMENT
!
vlan 20
 name SERVERS
!
vlan 100
 name USERS
!
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
!
interface GigabitEthernet0/0
 description Uplink to ISP
 ip address 203.0.113.1 255.255.255.252
 ip access-group OUTSIDE-IN in
 no shutdown
!
interface GigabitEthernet0/1
 description Server VLAN
 switchport access vlan 20
 switchport mode access
 no shutdown
!
interface GigabitEthernet0/2
 shutdown
!
interface Vlan10
 description Management VLAN
 ip address 10.0.0.1 255.255.255.0
 no shutdown
!
control-plane
!
line con 0
 login local
 logging synchronous
!
line vty 0 4
 access-class VTY-ACCESS in
 transport input ssh
 login local
!
line vty 5 15
 access-class VTY-ACCESS in
 transport input ssh
 login local
!
end
"""


@pytest.fixture
def bad_cisco_config() -> str:
    """A poorly configured Cisco IOS config with many issues."""
    return """\
!
!
enable password cisco123
!
username admin password 0 admin123
!
no service password-encryption
!
snmp-server community public RO
snmp-server community private RW
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 no shutdown
!
interface GigabitEthernet0/1
!
interface GigabitEthernet0/2
!
ip access-list extended BLOCK-LIST
 permit ip any any
!
ip ssh version 1
hash md5
!
access-list 10 permit any
!
route-map MY-MAP permit 10
 match ip address prefix-list NONEXISTENT-PL
!
ip access-group MISSING-ACL in
!
switchport access vlan 999
!
line vty 0 4
 transport input telnet ssh
 password cisco
!
end
"""


@pytest.fixture
def junos_config() -> str:
    """A basic JunOS-style configuration."""
    return """\
system {
    host-name JUNOS-RTR-01;
    services {
        ssh;
    }
    login {
        user admin {
            class super-user;
            authentication {
                encrypted-password "$6$abc123";
            }
        }
    }
    syslog {
        host 10.0.0.10 {
            any info;
        }
    }
    ntp {
        server 10.0.0.1;
    }
    login-message "Authorized access only.";
}
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.0.1/24;
            }
        }
    }
}
firewall {
    filter PROTECT-RE {
        term allow-ssh {
            from {
                protocol tcp;
                destination-port 22;
            }
            then accept;
        }
        term default-deny {
            then {
                discard;
            }
        }
    }
}
"""


@pytest.fixture
def minimal_config() -> str:
    """A minimal, almost-empty configuration."""
    return """\
!
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
!
end
"""


@pytest.fixture
def empty_config() -> str:
    """An empty configuration."""
    return ""


@pytest.fixture
def config_with_acl_mismatch() -> str:
    """Config where ACL references don't match definitions."""
    return """\
hostname TEST-RTR
!
ip access-list extended REAL-ACL
 permit ip 10.0.0.0 0.0.0.255 any
 deny ip any any
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 ip access-group FAKE-ACL in
!
line vty 0 4
 access-class GHOST-ACL in
 transport input ssh
 login local
!
end
"""


@pytest.fixture
def config_with_prefix_list_mismatch() -> str:
    """Config where route-map references a nonexistent prefix-list."""
    return """\
hostname TEST-RTR
!
ip prefix-list REAL-LIST seq 10 permit 10.0.0.0/8
!
route-map MY-ROUTES permit 10
 match ip address prefix-list MISSING-LIST
!
end
"""


@pytest.fixture
def config_with_vlans() -> str:
    """Config with VLAN definitions and references."""
    return """\
hostname SWITCH-01
!
vlan 10
 name MGMT
!
vlan 20
 name SERVERS
!
interface GigabitEthernet0/1
 switchport access vlan 10
 switchport mode access
!
interface GigabitEthernet0/2
 switchport access vlan 30
 switchport mode access
!
end
"""
