"""
Reporter — Terminal output and JSON report generator
"""

import json
import os
from datetime import datetime
from typing import Dict


SEVERITY_ICONS = {
    "critical": "🔴 CRITICAL",
    "high":     "🟠 HIGH    ",
    "medium":   "🟡 MEDIUM  ",
    "low":      "🔵 LOW     ",
}

SEP = "─" * 56


class Reporter:

    def __init__(self, result: Dict):
        self.result = result

    def print_terminal(self):
        """Print formatted findings to terminal."""
        findings = self.result.get("findings", [])
        meta = self.result.get("meta", {})
        summary = self.result.get("summary", {})

        print(SEP)
        print(f" FINDINGS ({len(findings)} alerts)")
        print(SEP)

        if not findings:
            print("\n ✅  No threats detected above selected severity threshold.\n")
        else:
            # Sort: critical first
            order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            sorted_findings = sorted(findings, key=lambda x: order.get(x.get("severity", "low"), 3))

            for f in sorted_findings:
                sev = f.get("severity", "low").lower()
                icon = SEVERITY_ICONS.get(sev, "⚪ UNKNOWN ")
                print(f"\n {icon}  {f.get('type', 'Unknown')}")
                print(f"    Technique  : {f.get('technique', 'N/A')} ({f.get('tactic', 'N/A')})")
                if f.get("user"):
                    print(f"    User       : {f.get('user')}")
                if f.get("source_ip") and f.get("source_ip") != "N/A":
                    print(f"    Source IP  : {f.get('source_ip')}")
                if f.get("host"):
                    print(f"    Host       : {f.get('host')}")
                print(f"    Detail     : {f.get('detail', '')}")
                print(f"    Time       : {f.get('timestamp', 'N/A')}")
                if f.get("remediation"):
                    print(f"    Remediation: {f.get('remediation')}")

        print(f"\n{SEP}")
        print(" SUMMARY")
        print(SEP)
        print(f" Total events  : {summary.get('total_events', 0):,}")
        print(f" Findings      : {summary.get('total_findings', 0)}")
        print(f" 🔴 Critical   : {summary.get('critical', 0)}")
        print(f" 🟠 High       : {summary.get('high', 0)}")
        print(f" 🟡 Medium     : {summary.get('medium', 0)}")
        print(f" 🔵 Low        : {summary.get('low', 0)}")
        print(SEP + "\n")

    def save_json(self, output_path: str):
        """Save full result as formatted JSON report."""
        os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else ".", exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(self.result, f, indent=2, default=str)
