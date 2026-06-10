"""
Windows Event Log Parser
Supports: JSON export from Event Viewer / Winlogbeat / Splunk
Normalises all events to a common schema for detectors.
"""

import json
import os
from datetime import datetime
from typing import List, Dict


class WindowsEventParser:
    """
    Parse Windows Event Log exports (JSON lines or JSON array).
    Normalises to common event schema:
    {
        "timestamp": "ISO8601",
        "event_id": int,
        "host": str,
        "user": str,
        "source_ip": str,
        "logon_type": str,
        "process": str,
        "target_object": str,
        "message": str,
        "raw": dict  (original event)
    }
    """

    SUPPORTED_EVENT_IDS = {
        4624: "Successful Logon",
        4625: "Failed Logon",
        4648: "Logon with Explicit Credentials",
        4672: "Special Privileges Assigned",
        4688: "Process Creation",
        4698: "Scheduled Task Created",
        4702: "Scheduled Task Updated",
        4720: "User Account Created",
        4728: "Member Added to Security Group",
        4732: "Member Added to Local Group",
        4756: "Member Added to Universal Group",
        1102: "Security Log Cleared",
        104:  "System Log Cleared",
        7036: "Service State Changed",
        7040: "Service Start Type Changed",
        4103: "PowerShell Pipeline Execution",
        4104: "PowerShell Script Block",
        10:   "Sysmon: Process Access",
        13:   "Sysmon: Registry Value Set",
        8:    "Sysmon: CreateRemoteThread",
        3:    "Sysmon: Network Connection",
        4769: "Kerberos Service Ticket Request",
    }

    def __init__(self, filepath: str):
        self.filepath = filepath
        self.raw_events = []

    def parse(self) -> List[Dict]:
        """Load and normalise all events from file."""
        self._load_file()
        normalised = [self._normalise(e) for e in self.raw_events]
        return [e for e in normalised if e is not None]

    def _load_file(self):
        """Support JSON array or JSON-lines format."""
        with open(self.filepath, "r", encoding="utf-8", errors="replace") as f:
            content = f.read().strip()

        if content.startswith("["):
            # JSON array
            self.raw_events = json.loads(content)
        else:
            # JSON lines (one event per line)
            for line in content.splitlines():
                line = line.strip()
                if line:
                    try:
                        self.raw_events.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

    def _normalise(self, raw: dict) -> dict | None:
        """Map raw Windows event fields to common schema."""
        try:
            # Support both flat and nested formats (Winlogbeat wraps in winlog.*)
            winlog = raw.get("winlog", {})
            event_data = winlog.get("event_data", raw.get("EventData", raw))

            event_id = (
                raw.get("EventID") or
                raw.get("event", {}).get("code") or
                winlog.get("event_id") or
                raw.get("event_id")
            )

            timestamp = (
                raw.get("TimeCreated") or
                raw.get("@timestamp") or
                raw.get("timestamp") or
                datetime.now().isoformat()
            )

            return {
                "timestamp":    str(timestamp),
                "event_id":     int(event_id) if event_id else 0,
                "host":         raw.get("Computer") or raw.get("host", {}).get("name", "unknown"),
                "user":         event_data.get("SubjectUserName") or event_data.get("TargetUserName", ""),
                "source_ip":    event_data.get("IpAddress") or event_data.get("src_ip", ""),
                "logon_type":   str(event_data.get("LogonType", "")),
                "process":      event_data.get("NewProcessName") or event_data.get("Image", ""),
                "target_object":event_data.get("TargetObject", ""),
                "target_image": event_data.get("TargetImage", ""),
                "source_image": event_data.get("SourceImage", ""),
                "granted_access":event_data.get("GrantedAccess", ""),
                "service_name": event_data.get("ServiceName", ""),
                "ticket_enc":   event_data.get("TicketEncryptionType", ""),
                "cmd_line":     event_data.get("CommandLine") or event_data.get("ScriptBlockText", ""),
                "auth_package": event_data.get("AuthenticationPackageName", ""),
                "sam_account":  event_data.get("SAMAccountName", ""),
                "message":      raw.get("Message", ""),
                "raw":          raw,
            }
        except Exception:
            return None
