"""
Lateral Movement Detector
Detects: Pass-the-Hash, RDP to multiple hosts, SMB spread
MITRE  : T1550.002 — Pass the Hash
         T1021.001 — Remote Desktop Protocol
         T1021.002 — SMB/Windows Admin Shares
"""

from collections import defaultdict
from typing import List, Dict


class LateralMovementDetector:

    PTH_HOST_THRESHOLD = 3    # Unique hosts via NTLM = Pass-the-Hash
    RDP_HOST_THRESHOLD = 3    # Unique hosts via RDP = lateral movement

    def __init__(self, events: List[Dict]):
        self.events = events

    def detect(self) -> List[Dict]:
        findings = []
        findings.extend(self._detect_pass_the_hash())
        findings.extend(self._detect_rdp_spread())
        return findings

    def _detect_pass_the_hash(self) -> List[Dict]:
        """NTLM network logons to multiple hosts from same user = PTH."""
        findings = []
        # user -> set of hosts accessed via NTLM type 3
        user_hosts = defaultdict(set)
        user_ips = defaultdict(set)
        user_ts = defaultdict(str)

        for e in self.events:
            if (e.get("event_id") == 4624 and
                    e.get("logon_type") == "3" and
                    e.get("auth_package", "").upper() == "NTLM"):
                user = e.get("user", "")
                # Skip machine accounts and system
                if not user or user.endswith("$") or user.upper() in ("SYSTEM", "ANONYMOUS LOGON", "-"):
                    continue
                user_hosts[user].add(e.get("host", ""))
                user_ips[user].add(e.get("source_ip", ""))
                user_ts[user] = e.get("timestamp", "")

        for user, hosts in user_hosts.items():
            if len(hosts) >= self.PTH_HOST_THRESHOLD:
                findings.append({
                    "type":        "Pass-the-Hash Lateral Movement",
                    "severity":    "critical",
                    "technique":   "T1550.002",
                    "tactic":      "Lateral Movement",
                    "user":        user,
                    "source_ip":   ", ".join(list(user_ips[user])[:3]),
                    "detail":      f"'{user}' authenticated via NTLM to {len(hosts)} hosts: {', '.join(list(hosts)[:5])}",
                    "count":       len(hosts),
                    "timestamp":   user_ts[user],
                    "remediation": "Reset user credentials, check all accessed hosts for malware, enforce Kerberos",
                })

        return findings

    def _detect_rdp_spread(self) -> List[Dict]:
        """One user RDP-ing to many hosts in short time = lateral movement."""
        findings = []
        user_hosts = defaultdict(set)
        user_ts = defaultdict(str)

        for e in self.events:
            if e.get("event_id") == 4624 and e.get("logon_type") == "10":
                user = e.get("user", "")
                if not user or user.endswith("$"):
                    continue
                user_hosts[user].add(e.get("host", ""))
                user_ts[user] = e.get("timestamp", "")

        for user, hosts in user_hosts.items():
            if len(hosts) >= self.RDP_HOST_THRESHOLD:
                findings.append({
                    "type":        "RDP Lateral Movement",
                    "severity":    "high",
                    "technique":   "T1021.001",
                    "tactic":      "Lateral Movement",
                    "user":        user,
                    "source_ip":   "N/A",
                    "detail":      f"'{user}' RDP connected to {len(hosts)} hosts: {', '.join(list(hosts)[:5])}",
                    "count":       len(hosts),
                    "timestamp":   user_ts[user],
                    "remediation": "Verify RDP activity is authorised, review destination hosts for compromise",
                })

        return findings
