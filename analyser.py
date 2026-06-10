#!/usr/bin/env python3
"""
SOC Log Analyser & Alert Triage Tool
Author  : Lookup World SOC Lab
GitHub  : https://github.com/YOUR_USERNAME/soc-log-analyser
License : MIT

Usage:
    python analyser.py --type windows --file logs/samples/windows-events.json
    python analyser.py --type linux   --file /var/log/auth.log --report reports/out.json
    python analyser.py --type firewall --file logs/samples/fw.log --slack
"""

import argparse
import sys
import os
from datetime import datetime

from parsers.windows_parser import WindowsEventParser
from parsers.linux_parser import LinuxAuthParser
from parsers.firewall_parser import FirewallParser
from detectors.brute_force import BruteForceDetector
from detectors.privilege_esc import PrivilegeEscDetector
from detectors.lateral_move import LateralMovementDetector
from detectors.defense_evasion import DefenseEvasionDetector
from detectors.port_scan import PortScanDetector
from utils.reporter import Reporter
from utils.alerting import Alerter


BANNER = """
╔══════════════════════════════════════════════════════╗
║         SOC LOG ANALYSER — ALERT TRIAGE TOOL         ║
║         Lookup World SOC Lab  |  MITRE ATT&CK         ║
╚══════════════════════════════════════════════════════╝
"""

PARSERS = {
    "windows":  WindowsEventParser,
    "linux":    LinuxAuthParser,
    "firewall": FirewallParser,
}

DETECTORS = [
    BruteForceDetector,
    PrivilegeEscDetector,
    LateralMovementDetector,
    DefenseEvasionDetector,
    PortScanDetector,
]


def parse_args():
    parser = argparse.ArgumentParser(
        description="SOC Log Analyser — Detect threats in Windows/Linux/Firewall logs"
    )
    parser.add_argument(
        "--type", required=True,
        choices=["windows", "linux", "firewall"],
        help="Log type to analyse"
    )
    parser.add_argument(
        "--file", required=True,
        help="Path to log file"
    )
    parser.add_argument(
        "--report",
        help="Save JSON report to this path (e.g. reports/output.json)"
    )
    parser.add_argument(
        "--slack", action="store_true",
        help="Send Slack alert for high/critical findings"
    )
    parser.add_argument(
        "--email", action="store_true",
        help="Send email alert for critical findings"
    )
    parser.add_argument(
        "--min-severity", default="low",
        choices=["low", "medium", "high", "critical"],
        help="Minimum severity to display (default: low)"
    )
    parser.add_argument(
        "--config", default="config/config.yaml",
        help="Path to config file (default: config/config.yaml)"
    )
    return parser.parse_args()


def run_analysis(log_type: str, filepath: str, min_severity: str = "low") -> dict:
    """
    Core analysis pipeline:
    1. Parse log file into normalised event list
    2. Run all detectors against events
    3. Return structured findings
    """
    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Analysing : {filepath}")
    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Log type  : {log_type.title()} Event Log")

    # Step 1 — Parse
    parser_class = PARSERS[log_type]
    parser = parser_class(filepath)
    events = parser.parse()

    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Events    : {len(events):,} parsed\n")

    # Step 2 — Detect
    all_findings = []
    for detector_class in DETECTORS:
        detector = detector_class(events)
        findings = detector.detect()
        all_findings.extend(findings)

    # Step 3 — Filter by severity
    severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    threshold = severity_order.get(min_severity, 0)
    filtered = [f for f in all_findings if severity_order.get(f.get("severity", "low"), 0) >= threshold]

    return {
        "meta": {
            "analysed_at": datetime.now().isoformat(),
            "file": filepath,
            "log_type": log_type,
            "total_events": len(events),
            "total_findings": len(filtered),
        },
        "findings": filtered,
        "summary": build_summary(filtered, len(events)),
    }


def build_summary(findings: list, total_events: int) -> dict:
    """Count findings by severity."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = f.get("severity", "low").lower()
        if sev in counts:
            counts[sev] += 1
    return {"total_events": total_events, "total_findings": len(findings), **counts}


def main():
    print(BANNER)
    args = parse_args()

    # Validate file exists
    if not os.path.isfile(args.file):
        print(f"[ERROR] File not found: {args.file}")
        sys.exit(1)

    # Run analysis
    result = run_analysis(args.type, args.file, args.min_severity)

    # Print report to terminal
    reporter = Reporter(result)
    reporter.print_terminal()

    # Save JSON report
    if args.report:
        reporter.save_json(args.report)
        print(f"\n[INFO] Report saved: {args.report}")

    # Send alerts
    alerter = Alerter(config_path=args.config)

    if args.slack:
        alerter.send_slack(result)

    if args.email:
        alerter.send_email(result)

    # Exit code — non-zero if critical findings exist
    has_critical = result["summary"]["critical"] > 0
    sys.exit(1 if has_critical else 0)


if __name__ == "__main__":
    main()
