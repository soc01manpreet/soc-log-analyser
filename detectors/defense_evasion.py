"""
Defense Evasion Detector
Detects: Log clearing, AV disabled, PowerShell obfuscation,
         Registry Run key persistence, masquerading
MITRE  : T1070.001 — Clear Windows Event Logs
         T1562.001 — Disable or Modify Tools
         T1059.001 — PowerShell Obfuscation
         T1547.001 — Registry Run Keys
"""

import re
from typing import List, Dict


POWERSHELL_SUSPICIOUS = [
    "-encodedcommand", "-enc ", "-ec ", "iex(", "invoke-expression",
    "downloadstring", "downloadfile", "webclient", "-nop ", "-noprofile",
    "-bypass", "-windowstyle hidden", "frombase64string",
    "system.net.webclient", "bitstransfer",
]


class DefenseEvasionDetector:

    def __init__(self, events: List[Dict]):
        self.events = events

    def detect(self) -> List[Dict]:
        findings = []
        findings.extend(self._detect_log_cleared())
        findings.extend(self._detect_av_disabled())
        findings.extend(self._detect_powershell_obfuscation())
        findings.extend(self._detect_registry_persistence())
        return findings

    def _detect_log_cleared(self) -> List[Dict]:
        findings = []
        for e in self.events:
            if e.get("event_id") in (1102, 104):
                log_type = "Security Log" if e.get("event_id") == 1102 else "System Log"
                findings.append({
                    "type":        f"Windows {log_type} Cleared",
                    "severity":    "critical",
                    "technique":   "T1070.001",
                    "tactic":      "Defense Evasion",
                    "host":        e.get("host", ""),
                    "user":        e.get("user", ""),
                    "source_ip":   e.get("source_ip", ""),
                    "detail":      f"{log_type} was cleared by '{e.get('user', 'unknown')}'",
                    "timestamp":   e.get("timestamp", ""),
                    "remediation": "Investigate what activity was being hidden; check backup logs / SIEM for gaps",
                })
        return findings

    def _detect_av_disabled(self) -> List[Dict]:
        findings = []
        av_keywords = ["defender", "antivirus", "antimalware", "firewall", "crowdstrike", "sentinel"]
        stop_keywords = ["stopped", "disabled", "turned off", "deactivated"]

        for e in self.events:
            if e.get("event_id") in (7036, 7040):
                msg = e.get("message", "").lower()
                has_av = any(k in msg for k in av_keywords)
                has_stop = any(k in msg for k in stop_keywords)
                if has_av and has_stop:
                    findings.append({
                        "type":        "Security Tool Disabled",
                        "severity":    "critical",
                        "technique":   "T1562.001",
                        "tactic":      "Defense Evasion",
                        "host":        e.get("host", ""),
                        "user":        e.get("user", ""),
                        "detail":      f"Security service modified: {e.get('message', '')[:120]}",
                        "timestamp":   e.get("timestamp", ""),
                        "remediation": "Re-enable security tools, investigate who/what disabled them",
                    })
        return findings

    def _detect_powershell_obfuscation(self) -> List[Dict]:
        findings = []
        for e in self.events:
            if e.get("event_id") in (4104, 4103):
                cmd = e.get("cmd_line", "").lower()
                matched = [kw for kw in POWERSHELL_SUSPICIOUS if kw in cmd]
                if matched:
                    severity = "critical" if len(matched) >= 3 else "high"
                    findings.append({
                        "type":        "Suspicious PowerShell Execution",
                        "severity":    severity,
                        "technique":   "T1059.001",
                        "tactic":      "Execution / Defense Evasion",
                        "host":        e.get("host", ""),
                        "user":        e.get("user", ""),
                        "source_ip":   e.get("source_ip", ""),
                        "detail":      f"Indicators found: {', '.join(matched)} | Snippet: {cmd[:100]}...",
                        "timestamp":   e.get("timestamp", ""),
                        "remediation": "Review full script block, check parent process, check for downloads",
                    })
        return findings

    def _detect_registry_persistence(self) -> List[Dict]:
        findings = []
        run_key_patterns = [
            "\\run\\", "\\runonce\\",
            "\\currentversion\\run"
        ]
        legit_paths = ["\\windows\\", "\\program files\\", "\\program files (x86)\\"]

        for e in self.events:
            if e.get("event_id") == 13:
                target = e.get("target_object", "").lower()
                process = e.get("process", "").lower()

                is_run_key = any(p in target for p in run_key_patterns)
                is_legit = any(p in process for p in legit_paths)

                if is_run_key and not is_legit:
                    findings.append({
                        "type":        "Registry Run Key Persistence",
                        "severity":    "high",
                        "technique":   "T1547.001",
                        "tactic":      "Persistence",
                        "host":        e.get("host", ""),
                        "user":        e.get("user", ""),
                        "detail":      f"Key modified: '{e.get('target_object', '')}' by process '{e.get('process', '')}'",
                        "process":     e.get("process", ""),
                        "timestamp":   e.get("timestamp", ""),
                        "remediation": "Delete suspicious run key, investigate creating process",
                    })
        return findings
