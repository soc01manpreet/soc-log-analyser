"""
Linux Auth Log Parser
Supports: /var/log/auth.log, /var/log/secure (RHEL/CentOS)
Parses SSH failures, sudo usage, su attempts, new users.
"""

import re
from datetime import datetime
from typing import List, Dict


class LinuxAuthParser:
    """
    Parse Linux auth.log / secure log.
    Common log line format:
        Jun  1 10:23:45 hostname sshd[1234]: Failed password for invalid user root from 192.168.1.100 port 22 ssh2
    """

    # Regex patterns for common auth log entries
    PATTERNS = {
        "ssh_failed": re.compile(
            r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\S+)\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+"
            r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<src_ip>\S+) port \d+"
        ),
        "ssh_success": re.compile(
            r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\S+)\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+"
            r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<src_ip>\S+)"
        ),
        "sudo": re.compile(
            r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\S+)\s+(?P<host>\S+)\s+sudo.*?:\s+"
            r"(?P<user>\S+)\s+:.*?COMMAND=(?P<command>.+)"
        ),
        "su_failed": re.compile(
            r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\S+)\s+(?P<host>\S+)\s+su.*?:\s+"
            r"FAILED su for (?P<user>\S+) by (?P<by_user>\S+)"
        ),
        "new_user": re.compile(
            r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\S+)\s+(?P<host>\S+)\s+useradd.*?:\s+"
            r"new user: name=(?P<user>\S+)"
        ),
        "passwd_change": re.compile(
            r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\S+)\s+(?P<host>\S+)\s+passwd.*?:\s+"
            r"password changed for (?P<user>\S+)"
        ),
    }

    def __init__(self, filepath: str):
        self.filepath = filepath

    def parse(self) -> List[Dict]:
        """Parse log file, return list of normalised events."""
        events = []
        try:
            with open(self.filepath, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    event = self._parse_line(line.strip())
                    if event:
                        events.append(event)
        except FileNotFoundError:
            print(f"[ERROR] File not found: {self.filepath}")
        return events

    def _parse_line(self, line: str) -> dict | None:
        """Match line against all patterns, return normalised event."""
        for event_type, pattern in self.PATTERNS.items():
            match = pattern.search(line)
            if match:
                data = match.groupdict()
                return {
                    "timestamp":    self._build_timestamp(data),
                    "event_type":   event_type,
                    "event_id":     self._event_type_to_id(event_type),
                    "host":         data.get("host", "unknown"),
                    "user":         data.get("user", ""),
                    "source_ip":    data.get("src_ip", ""),
                    "logon_type":   "ssh" if "ssh" in event_type else "local",
                    "process":      data.get("command", ""),
                    "target_object": "",
                    "message":      line,
                    "raw":          {"line": line, "type": event_type},
                }
        return None

    def _build_timestamp(self, data: dict) -> str:
        """Build ISO timestamp from syslog date parts."""
        try:
            year = datetime.now().year
            ts = datetime.strptime(
                f"{year} {data.get('month','Jan')} {data.get('day','1').zfill(2)} {data.get('time','00:00:00')}",
                "%Y %b %d %H:%M:%S"
            )
            return ts.isoformat()
        except Exception:
            return datetime.now().isoformat()

    def _event_type_to_id(self, event_type: str) -> int:
        """Map event type string to pseudo event ID for detector compatibility."""
        mapping = {
            "ssh_failed":    4625,
            "ssh_success":   4624,
            "sudo":          4672,
            "su_failed":     4625,
            "new_user":      4720,
            "passwd_change": 4723,
        }
        return mapping.get(event_type, 0)
