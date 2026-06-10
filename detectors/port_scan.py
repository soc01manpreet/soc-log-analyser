"""
Port Scan Detector
Detects: Horizontal scan (one IP → many hosts),
         Vertical scan (one IP → many ports on one host),
         Service enumeration
MITRE  : T1046 — Network Service Discovery
"""

from collections import defaultdict
from typing import List, Dict


class PortScanDetector:

    VERT_SCAN_THRESHOLD = 20   # Unique ports on one host = port scan
    HORIZ_SCAN_THRESHOLD = 10  # Unique hosts from one IP = host sweep

    def __init__(self, events: List[Dict]):
        self.events = events

    def detect(self) -> List[Dict]:
        findings = []
        findings.extend(self._detect_vertical_scan())
        findings.extend(self._detect_horizontal_scan())
        return findings

    def _detect_vertical_scan(self) -> List[Dict]:
        """One source scanning many ports on one destination."""
        findings = []
        # (src_ip, dst_ip) -> set of dst_ports
        conn_map = defaultdict(set)
        ts_map = defaultdict(str)

        for e in self.events:
            if e.get("event_id") == 9001 and e.get("dst_port"):
                key = (e.get("source_ip", ""), e.get("dest_ip", ""))
                conn_map[key].add(e.get("dst_port"))
                ts_map[key] = e.get("timestamp", "")

        for (src_ip, dst_ip), ports in conn_map.items():
            if len(ports) >= self.VERT_SCAN_THRESHOLD:
                severity = "critical" if len(ports) > 100 else "high"
                findings.append({
                    "type":        "Port Scan Detected (Vertical)",
                    "severity":    severity,
                    "technique":   "T1046",
                    "tactic":      "Discovery",
                    "source_ip":   src_ip,
                    "user":        "",
                    "detail":      f"{src_ip} scanned {len(ports)} ports on {dst_ip}. Top ports: {sorted(list(ports))[:10]}",
                    "count":       len(ports),
                    "timestamp":   ts_map[(src_ip, dst_ip)],
                    "remediation": "Block source IP at perimeter, investigate source host for infection",
                })
        return findings

    def _detect_horizontal_scan(self) -> List[Dict]:
        """One source hitting many different destination hosts."""
        findings = []
        # src_ip -> set of dst_ips
        sweep_map = defaultdict(set)
        ts_map = defaultdict(str)

        for e in self.events:
            if e.get("event_id") == 9001 and e.get("dest_ip"):
                src = e.get("source_ip", "")
                sweep_map[src].add(e.get("dest_ip"))
                ts_map[src] = e.get("timestamp", "")

        for src_ip, dst_ips in sweep_map.items():
            if len(dst_ips) >= self.HORIZ_SCAN_THRESHOLD:
                findings.append({
                    "type":        "Host Sweep / Horizontal Scan",
                    "severity":    "high",
                    "technique":   "T1046",
                    "tactic":      "Discovery",
                    "source_ip":   src_ip,
                    "user":        "",
                    "detail":      f"{src_ip} contacted {len(dst_ips)} unique hosts — possible network reconnaissance",
                    "count":       len(dst_ips),
                    "timestamp":   ts_map[src_ip],
                    "remediation": "Investigate source host, check if scan matches known asset management tools",
                })
        return findings
