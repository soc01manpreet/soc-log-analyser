"""
Privilege Escalation Detector
Detects: LSASS access, new admin accounts, Kerberoasting,
         scheduled tasks, process injection
MITRE  : T1003.001 — LSASS Memory Dump
         T1136.001 — Create Local Account
         T1558.003 — Kerberoasting
         T1053.005 — Scheduled Task
         T1055    — Process Injection
"""

from collections import defaultdict
from datetime import datetime
from typing import List, Dict

LSASS_DUMP_ACCESS_RIGHTS = {
    "0x1010", "0x1410", "0x147a", "0x1fffff",
    "0x1038", "0x40", "0x1f3fff"
}


class PrivilegeEscDetector:

    KERBEROAST_THRESHOLD = 3   # RC4 TGS requests in one session

    def __init__(self, events: List[Dict]):
        self.events = events

    def detect(self) -> List[Dict]:
        findings = []
        findings.extend(self._detect_lsass_access())
        findings.extend(self._detect_new_account())
        findings.extend(self._detect_kerberoasting())
        findings.extend(self._detect_scheduled_task())
        findings.extend(self._detect_process_injection())
        return findings

    def _detect_lsass_access(self) -> List[Dict]:
        findings = []
        for e in self.events:
            if e.get("event_id") == 10:
                target = e.get("target_image", "").lower()
                source = e.get("source_image", "").lower()
                granted = e.get("granted_access", "").lower()

                if "lsass.exe" in target:
                    # Filter known legitimate processes
                    legit = any(p in source for p in [
                        "windows\\system32", "windows\\syswow64",
                        "program files\\windows defender",
                        "program files\\microsoft monitoring"
                    ])
                    if not legit or granted in LSASS_DUMP_ACCESS_RIGHTS:
                        findings.append({
                            "type":        "LSASS Memory Access (Credential Dump)",
                            "severity":    "critical",
                            "technique":   "T1003.001",
                            "tactic":      "Credential Access",
                            "host":        e.get("host", ""),
                            "user":        e.get("user", ""),
                            "source_ip":   e.get("source_ip", ""),
                            "detail":      f"Process '{source}' accessed lsass.exe with access='{granted}'",
                            "process":     source,
                            "timestamp":   e.get("timestamp", ""),
                            "remediation": "Isolate host, run full AV scan, check for credential reuse across environment",
                        })
        return findings

    def _detect_new_account(self) -> List[Dict]:
        findings = []
        for e in self.events:
            if e.get("event_id") == 4720:
                new_acct = e.get("sam_account", "") or e.get("user", "")
                created_by = e.get("user", "")
                findings.append({
                    "type":        "New Local User Account Created",
                    "severity":    "critical",
                    "technique":   "T1136.001",
                    "tactic":      "Persistence",
                    "host":        e.get("host", ""),
                    "user":        created_by,
                    "source_ip":   e.get("source_ip", ""),
                    "detail":      f"Account '{new_acct}' created by '{created_by}'",
                    "timestamp":   e.get("timestamp", ""),
                    "remediation": "Verify if account creation was authorised, disable if unknown",
                })
        return findings

    def _detect_kerberoasting(self) -> List[Dict]:
        findings = []
        rc4_requests = defaultdict(list)

        for e in self.events:
            if e.get("event_id") == 4769:
                enc = e.get("ticket_enc", "")
                svc = e.get("service_name", "")
                if enc == "0x17" and not svc.endswith("$"):
                    rc4_requests[e.get("source_ip", "unknown")].append({
                        "service": svc,
                        "user": e.get("user", ""),
                        "ts": e.get("timestamp", ""),
                    })

        for src_ip, requests in rc4_requests.items():
            if len(requests) >= self.KERBEROAST_THRESHOLD:
                services = [r["service"] for r in requests]
                findings.append({
                    "type":        "Kerberoasting Detected",
                    "severity":    "critical",
                    "technique":   "T1558.003",
                    "tactic":      "Credential Access",
                    "source_ip":   src_ip,
                    "user":        requests[0].get("user", ""),
                    "detail":      f"{len(requests)} RC4 TGS requests: {', '.join(services[:3])}...",
                    "count":       len(requests),
                    "timestamp":   requests[-1]["ts"],
                    "remediation": "Rotate all service account passwords, enable AES encryption for SPNs",
                })

        return findings

    def _detect_scheduled_task(self) -> List[Dict]:
        findings = []
        LEGIT_TASK_PATTERNS = ["microsoft", "windows", "adobe", "google", "update", "defender"]

        for e in self.events:
            if e.get("event_id") == 4698:
                task_name = e.get("message", "").lower()
                is_legit = any(p in task_name for p in LEGIT_TASK_PATTERNS)
                if not is_legit:
                    findings.append({
                        "type":        "Suspicious Scheduled Task Created",
                        "severity":    "high",
                        "technique":   "T1053.005",
                        "tactic":      "Persistence / Execution",
                        "host":        e.get("host", ""),
                        "user":        e.get("user", ""),
                        "source_ip":   e.get("source_ip", ""),
                        "detail":      f"Non-standard scheduled task created by '{e.get('user')}'",
                        "timestamp":   e.get("timestamp", ""),
                        "remediation": "Review task action and command, remove if unauthorised",
                    })
        return findings

    def _detect_process_injection(self) -> List[Dict]:
        findings = []
        for e in self.events:
            if e.get("event_id") == 8:  # Sysmon CreateRemoteThread
                src = e.get("source_image", "").lower()
                tgt = e.get("target_image", "").lower()
                # Flag if source and target are both in system32 (suspicious) or unknown source
                if src and tgt and "lsass" not in tgt:
                    findings.append({
                        "type":        "Process Injection (CreateRemoteThread)",
                        "severity":    "critical",
                        "technique":   "T1055",
                        "tactic":      "Privilege Escalation / Defense Evasion",
                        "host":        e.get("host", ""),
                        "user":        e.get("user", ""),
                        "detail":      f"'{src}' injected thread into '{tgt}'",
                        "process":     src,
                        "timestamp":   e.get("timestamp", ""),
                        "remediation": "Isolate host, investigate source process, check for lateral movement",
                    })
        return findings
