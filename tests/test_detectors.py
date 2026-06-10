#!/usr/bin/env python3
"""
Unit Tests — SOC Log Analyser Detectors
Run: python -m pytest tests/ -v
  or: python tests/test_detectors.py
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import unittest
from detectors.brute_force import BruteForceDetector
from detectors.privilege_esc import PrivilegeEscDetector
from detectors.defense_evasion import DefenseEvasionDetector
from detectors.lateral_move import LateralMovementDetector
from detectors.port_scan import PortScanDetector


def make_event(**kwargs):
    """Helper to build a minimal event dict."""
    defaults = {
        "timestamp": "2024-06-01T10:00:00",
        "event_id": 0,
        "host": "TEST-HOST",
        "user": "testuser",
        "source_ip": "192.168.1.100",
        "logon_type": "",
        "process": "",
        "target_object": "",
        "target_image": "",
        "source_image": "",
        "granted_access": "",
        "service_name": "",
        "ticket_enc": "",
        "cmd_line": "",
        "auth_package": "",
        "sam_account": "",
        "message": "",
        "raw": {},
    }
    defaults.update(kwargs)
    return defaults


class TestBruteForceDetector(unittest.TestCase):

    def test_brute_force_detected(self):
        """11 failed logins from same IP should trigger HIGH alert."""
        events = [make_event(event_id=4625, user="admin", source_ip="10.0.0.1") for _ in range(11)]
        findings = BruteForceDetector(events).detect()
        types = [f["type"] for f in findings]
        self.assertIn("Brute Force Login Attempt", types)

    def test_brute_force_not_triggered_below_threshold(self):
        """9 failed logins should NOT trigger."""
        events = [make_event(event_id=4625, user="admin", source_ip="10.0.0.1") for _ in range(9)]
        findings = BruteForceDetector(events).detect()
        bf_findings = [f for f in findings if f["type"] == "Brute Force Login Attempt"]
        self.assertEqual(len(bf_findings), 0)

    def test_password_spray_detected(self):
        """One IP targeting 5+ different users = password spray."""
        events = [
            make_event(event_id=4625, user=f"user{i}", source_ip="10.0.0.1")
            for i in range(6)
        ]
        findings = BruteForceDetector(events).detect()
        types = [f["type"] for f in findings]
        self.assertIn("Password Spray Detected", types)

    def test_success_after_brute_force(self):
        """Success after 10+ failures = critical finding."""
        events = [make_event(event_id=4625, user="admin", source_ip="10.0.0.1") for _ in range(11)]
        events.append(make_event(event_id=4624, user="admin", source_ip="10.0.0.1"))
        findings = BruteForceDetector(events).detect()
        types = [f["type"] for f in findings]
        self.assertIn("Successful Login After Brute Force", types)


class TestPrivilegeEscDetector(unittest.TestCase):

    def test_lsass_access_detected(self):
        """Mimikatz accessing lsass.exe should be critical."""
        events = [make_event(
            event_id=10,
            source_image="C:\\Users\\attacker\\mimikatz.exe",
            target_image="C:\\Windows\\System32\\lsass.exe",
            granted_access="0x1010"
        )]
        findings = PrivilegeEscDetector(events).detect()
        types = [f["type"] for f in findings]
        self.assertIn("LSASS Memory Access (Credential Dump)", types)

    def test_new_account_detected(self):
        """Event 4720 should trigger new account finding."""
        events = [make_event(event_id=4720, user="jdoe", sam_account="backdoor_admin")]
        findings = PrivilegeEscDetector(events).detect()
        types = [f["type"] for f in findings]
        self.assertIn("New Local User Account Created", types)

    def test_kerberoasting_detected(self):
        """3+ RC4 TGS requests should trigger Kerberoasting."""
        events = [
            make_event(event_id=4769, ticket_enc="0x17", service_name=f"HTTP/server{i}", source_ip="10.0.0.1")
            for i in range(4)
        ]
        findings = PrivilegeEscDetector(events).detect()
        types = [f["type"] for f in findings]
        self.assertIn("Kerberoasting Detected", types)


class TestDefenseEvasionDetector(unittest.TestCase):

    def test_log_cleared_1102(self):
        """Event 1102 = security log cleared."""
        events = [make_event(event_id=1102, user="jdoe")]
        findings = DefenseEvasionDetector(events).detect()
        types = [f["type"] for f in findings]
        self.assertTrue(any("Log Cleared" in t for t in types))

    def test_powershell_obfuscation_detected(self):
        """PowerShell with -enc and IEX should trigger."""
        events = [make_event(
            event_id=4104,
            cmd_line="powershell.exe -enc BASE64DATA -nop -bypass IEX downloadstring"
        )]
        findings = DefenseEvasionDetector(events).detect()
        types = [f["type"] for f in findings]
        self.assertIn("Suspicious PowerShell Execution", types)

    def test_av_disabled_detected(self):
        """Service stop message for Defender should trigger."""
        events = [make_event(
            event_id=7036,
            message="Windows Defender Antivirus Service has stopped running"
        )]
        findings = DefenseEvasionDetector(events).detect()
        types = [f["type"] for f in findings]
        self.assertIn("Security Tool Disabled", types)


class TestLateralMovementDetector(unittest.TestCase):

    def test_pth_detected(self):
        """NTLM logon type 3 to 3+ hosts from same user = PTH."""
        events = [
            make_event(event_id=4624, user="jdoe", logon_type="3",
                       auth_package="NTLM", host=f"SERVER0{i}")
            for i in range(4)
        ]
        findings = LateralMovementDetector(events).detect()
        types = [f["type"] for f in findings]
        self.assertIn("Pass-the-Hash Lateral Movement", types)

    def test_rdp_spread_detected(self):
        """RDP logon type 10 to 3+ hosts = lateral move."""
        events = [
            make_event(event_id=4624, user="jdoe", logon_type="10", host=f"HOST0{i}")
            for i in range(4)
        ]
        findings = LateralMovementDetector(events).detect()
        types = [f["type"] for f in findings]
        self.assertIn("RDP Lateral Movement", types)


class TestPortScanDetector(unittest.TestCase):

    def test_vertical_scan_detected(self):
        """One src scanning 20+ ports on same dst = port scan."""
        events = [
            make_event(event_id=9001, source_ip="10.0.0.1",
                       dest_ip="192.168.1.10", dst_port=i)
            for i in range(1, 25)
        ]
        findings = PortScanDetector(events).detect()
        types = [f["type"] for f in findings]
        self.assertIn("Port Scan Detected (Vertical)", types)

    def test_horizontal_scan_detected(self):
        """One src hitting 10+ different hosts = sweep."""
        events = [
            make_event(event_id=9001, source_ip="10.0.0.1",
                       dest_ip=f"192.168.1.{i}", dst_port=80)
            for i in range(1, 15)
        ]
        findings = PortScanDetector(events).detect()
        types = [f["type"] for f in findings]
        self.assertIn("Host Sweep / Horizontal Scan", types)


if __name__ == "__main__":
    print("Running SOC Log Analyser unit tests...\n")
    unittest.main(verbosity=2)
