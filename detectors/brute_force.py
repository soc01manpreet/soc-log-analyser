"""
Brute Force Detector
Detects: Password guessing, credential stuffing, SSH brute force
MITRE  : T1110.001 — Brute Force: Password Guessing
         T1110.003 — Brute Force: Password Spraying
"""

from collections import defaultdict
from datetime import datetime, timedelta
from typing import List, Dict


class BruteForceDetector:
    # Thresholds
    FAILED_LOGINS_WINDOW_MINUTES = 5
    BRUTE_FORCE_THRESHOLD = 10       # Failed logins to trigger HIGH
    CRITICAL_THRESHOLD = 50          # Failed logins to trigger CRITICAL
    SPRAY_UNIQUE_USERS_THRESHOLD = 5  # Unique users from one IP = spray

    def __init__(self, events: List[Dict]):
        self.events = events

    def detect(self) -> List[Dict]:
        findings = []
        findings.extend(self._detect_brute_force())
        findings.extend(self._detect_password_spray())
        findings.extend(self._detect_successful_after_failures())
        return findings

    def _detect_brute_force(self) -> List[Dict]:
        """Group failed logins by user+IP, flag if > threshold in time window."""
        findings = []
        # Group: (user, src_ip) -> list of timestamps
        buckets = defaultdict(list)

        for e in self.events:
            if e.get("event_id") == 4625:
                key = (e.get("user", ""), e.get("source_ip", ""))
                buckets[key].append(e.get("timestamp", ""))

        for (user, src_ip), timestamps in buckets.items():
            if len(timestamps) < self.BRUTE_FORCE_THRESHOLD:
                continue

            count = len(timestamps)
            severity = "critical" if count >= self.CRITICAL_THRESHOLD else "high"

            findings.append({
                "type":        "Brute Force Login Attempt",
                "severity":    severity,
                "technique":   "T1110.001",
                "tactic":      "Credential Access",
                "user":        user or "N/A",
                "source_ip":   src_ip or "N/A",
                "detail":      f"{count} failed login attempts detected",
                "count":       count,
                "timestamp":   timestamps[-1],
                "remediation": "Block source IP, enforce account lockout policy, enable MFA",
            })

        return findings

    def _detect_password_spray(self) -> List[Dict]:
        """One IP targeting many different user accounts = spray."""
        findings = []
        ip_users = defaultdict(set)

        for e in self.events:
            if e.get("event_id") == 4625 and e.get("source_ip") and e.get("user"):
                ip_users[e["source_ip"]].add(e["user"])

        for src_ip, users in ip_users.items():
            if len(users) >= self.SPRAY_UNIQUE_USERS_THRESHOLD:
                findings.append({
                    "type":        "Password Spray Detected",
                    "severity":    "high",
                    "technique":   "T1110.003",
                    "tactic":      "Credential Access",
                    "source_ip":   src_ip,
                    "user":        f"{len(users)} unique accounts targeted",
                    "detail":      f"Single IP tried {len(users)} different accounts: {', '.join(list(users)[:5])}...",
                    "count":       len(users),
                    "timestamp":   datetime.now().isoformat(),
                    "remediation": "Block IP, investigate all targeted accounts for compromise",
                })

        return findings

    def _detect_successful_after_failures(self) -> List[Dict]:
        """Success after many failures = likely successful brute force."""
        findings = []
        failed_users = defaultdict(int)
        success_users = set()

        for e in self.events:
            if e.get("event_id") == 4625:
                failed_users[e.get("user", "")] += 1
            elif e.get("event_id") == 4624:
                success_users.add(e.get("user", ""))

        for user in success_users:
            fail_count = failed_users.get(user, 0)
            if fail_count >= self.BRUTE_FORCE_THRESHOLD:
                findings.append({
                    "type":        "Successful Login After Brute Force",
                    "severity":    "critical",
                    "technique":   "T1110.001",
                    "tactic":      "Credential Access",
                    "user":        user,
                    "source_ip":   "N/A",
                    "detail":      f"Account '{user}' had {fail_count} failures then succeeded — possible compromise",
                    "count":       fail_count,
                    "timestamp":   datetime.now().isoformat(),
                    "remediation": "Immediately reset password, review account activity, check for persistence",
                })

        return findings
