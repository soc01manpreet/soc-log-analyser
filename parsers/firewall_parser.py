"""
Firewall Log Parser
Supports: pfSense, iptables, Cisco ASA, generic syslog firewall format
"""

import re
from datetime import datetime
from typing import List, Dict


class FirewallParser:
    """
    Parse firewall logs from multiple vendors.
    Normalises to common schema for port scan and C2 detection.
    """

    PATTERNS = {
        "pfsense": re.compile(
            r"(?P<timestamp>\w+\s+\d+\s+\S+)\s+\S+\s+filterlog.*?,"
            r"(?P<action>block|pass).*?,(?P<proto>tcp|udp|icmp).*?,"
            r"(?P<src_ip>\d+\.\d+\.\d+\.\d+),(?P<dst_ip>\d+\.\d+\.\d+\.\d+),"
            r"(?P<src_port>\d+),(?P<dst_port>\d+)"
        ),
        "iptables": re.compile(
            r"(?P<timestamp>\w+\s+\d+\s+\S+).*?SRC=(?P<src_ip>\S+)\s+DST=(?P<dst_ip>\S+)"
            r".*?PROTO=(?P<proto>\S+)\s+SPT=(?P<src_port>\d+)\s+DPT=(?P<dst_port>\d+)"
        ),
        "cisco_asa": re.compile(
            r"(?P<timestamp>\w+\s+\d+\s+\S+).*?%ASA-\d+-(?P<msg_id>\d+):.*?"
            r"(?P<action>Deny|Permit|Built|Teardown).*?"
            r"(?P<proto>tcp|udp|icmp).*?"
            r"(?P<src_ip>\d+\.\d+\.\d+\.\d+)/(?P<src_port>\d+).*?"
            r"(?P<dst_ip>\d+\.\d+\.\d+\.\d+)/(?P<dst_port>\d+)"
        ),
        "generic": re.compile(
            r"(?P<timestamp>\w+\s+\d+\s+\S+).*?"
            r"src[=\s]+(?P<src_ip>\d+\.\d+\.\d+\.\d+).*?"
            r"dst[=\s]+(?P<dst_ip>\d+\.\d+\.\d+\.\d+).*?"
            r"dport[=\s]+(?P<dst_port>\d+)"
        ),
    }

    def __init__(self, filepath: str):
        self.filepath = filepath

    def parse(self) -> List[Dict]:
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
        for vendor, pattern in self.PATTERNS.items():
            match = pattern.search(line)
            if match:
                data = match.groupdict()
                return {
                    "timestamp":   self._parse_timestamp(data.get("timestamp", "")),
                    "event_id":    9001,  # Custom ID for firewall events
                    "event_type":  "firewall",
                    "vendor":      vendor,
                    "host":        "firewall",
                    "user":        "",
                    "source_ip":   data.get("src_ip", ""),
                    "dest_ip":     data.get("dst_ip", ""),
                    "src_port":    int(data.get("src_port", 0) or 0),
                    "dst_port":    int(data.get("dst_port", 0) or 0),
                    "protocol":    data.get("proto", "").lower(),
                    "action":      data.get("action", "").lower(),
                    "message":     line,
                    "raw":         {"line": line, "vendor": vendor},
                }
        return None

    def _parse_timestamp(self, ts_str: str) -> str:
        try:
            year = datetime.now().year
            ts = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
            return ts.isoformat()
        except Exception:
            return datetime.now().isoformat()
