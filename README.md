# 🔍 SOC Log Analyser & Alert Triage Tool

A Python-based command-line tool for automated log analysis, threat detection, and alert triage. Parses **Windows Event Logs**, **Linux Auth Logs**, and **Firewall Logs** — detects brute force, privilege escalation, port scans, lateral movement, and more.

> Built for SOC Analysts to speed up Tier 1 triage. Outputs JSON reports and sends Slack/Email alerts.

---

## 🚀 Features

- ✅ Parse Windows Event Logs (EVTX / JSON export)
- ✅ Parse Linux auth.log / syslog
- ✅ Parse firewall logs (pfSense, iptables, Cisco ASA)
- ✅ Detect: brute force, port scan, privilege escalation, new accounts, log clearing
- ✅ Severity scoring (Low / Medium / High / Critical)
- ✅ JSON report output
- ✅ Slack webhook alerting
- ✅ Email alerting (SMTP)
- ✅ MITRE ATT&CK technique tagging on every finding
- ✅ CLI with flexible arguments

---

## 📁 Project Structure

```
soc-log-analyser/
├── analyser.py           # Main entry point
├── detectors/
│   ├── brute_force.py    # T1110 — Brute force detection
│   ├── port_scan.py      # T1046 — Port scan detection
│   ├── privilege_esc.py  # T1068 / T1136 — Privilege escalation
│   ├── lateral_move.py   # T1021 / T1550 — Lateral movement
│   └── defense_evasion.py# T1070 — Log clearing, AV disabled
├── parsers/
│   ├── windows_parser.py # Windows Event Log parser
│   ├── linux_parser.py   # Linux auth.log / syslog parser
│   └── firewall_parser.py# Firewall log parser
├── utils/
│   ├── alerting.py       # Slack + Email alerting
│   └── reporter.py       # JSON + terminal report generator
├── config/
│   └── config.yaml       # Thresholds and settings
├── logs/samples/         # Sample log files for testing
├── tests/                # Unit tests
└── requirements.txt
```

---

## ⚙️ Installation

```bash
git clone https://github.com/YOUR_USERNAME/soc-log-analyser.git
cd soc-log-analyser
pip install -r requirements.txt
```

---

## 🧪 Usage

```bash
# Analyse Windows Event Log export
python analyser.py --type windows --file logs/samples/windows-events.json

# Analyse Linux auth log
python analyser.py --type linux --file /var/log/auth.log

# Analyse firewall log
python analyser.py --type firewall --file logs/samples/firewall.log

# Output JSON report
python analyser.py --type windows --file logs/samples/windows-events.json --report reports/output.json

# Send Slack alert on findings
python analyser.py --type linux --file logs/samples/auth.log --slack

# Full analysis with all outputs
python analyser.py --type windows --file logs/samples/windows-events.json --report reports/output.json --slack --email
```

---

## 📊 Sample Output

```
╔══════════════════════════════════════════════════════╗
║         SOC LOG ANALYSER — THREAT REPORT             ║
╚══════════════════════════════════════════════════════╝

[2024-06-01 10:23:11] Analysing: logs/samples/windows-events.json
[2024-06-01 10:23:11] Log type : Windows Event Log
[2024-06-01 10:23:11] Events   : 1,247 parsed

──────────────────────────────────────────────────────
 FINDINGS (4 alerts)
──────────────────────────────────────────────────────

 🔴 CRITICAL  Kerberoasting Detected
    Technique : T1558.003
    User      : jdoe@CORP.LOCAL
    Detail    : 6 RC4 TGS requests in 30 seconds
    Host      : 192.168.1.100
    Time      : 2024-06-01 09:15:00

 🔴 CRITICAL  LSASS Memory Access
    Technique : T1003.001
    Process   : C:\Users\jdoe\mimikatz.exe
    Detail    : Accessed lsass.exe with GrantedAccess=0x1010
    Host      : WORKSTATION02
    Time      : 2024-06-01 15:00:00

 🟠 HIGH      Brute Force Login Attempt
    Technique : T1110.001
    User      : administrator
    Detail    : 47 failed logins in 5 minutes from 192.168.1.200
    Host      : DC01
    Time      : 2024-06-01 10:05:00

 🟡 MEDIUM    New Local Account Created
    Technique : T1136.001
    Created by: jdoe
    Account   : backdoor_admin
    Host      : SERVER01
    Time      : 2024-06-01 14:30:00

──────────────────────────────────────────────────────
 SUMMARY
──────────────────────────────────────────────────────
 Total events : 1,247
 Findings     : 4
 Critical     : 2
 High         : 1
 Medium       : 1
 Low          : 0
 Report saved : reports/output.json
──────────────────────────────────────────────────────
```

---

## 🔔 Alerting Setup

### Slack
```yaml
# config/config.yaml
alerting:
  slack:
    enabled: true
    webhook_url: "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"
    min_severity: "high"
```

### Email
```yaml
alerting:
  email:
    enabled: true
    smtp_host: "smtp.gmail.com"
    smtp_port: 587
    sender: "soc-alerts@yourdomain.com"
    recipients:
      - "analyst@yourdomain.com"
    min_severity: "critical"
```

---

## 🗺️ MITRE ATT&CK Coverage

| Detection | Technique | Tactic |
|---|---|---|
| Brute Force | T1110.001 | Credential Access |
| Kerberoasting | T1558.003 | Credential Access |
| LSASS Access | T1003.001 | Credential Access |
| Port Scan | T1046 | Discovery |
| New Local Account | T1136.001 | Persistence |
| Registry Run Key | T1547.001 | Persistence |
| Log Clearing | T1070.001 | Defense Evasion |
| RDP Lateral Movement | T1021.001 | Lateral Movement |
| Pass-the-Hash | T1550.002 | Lateral Movement |

---

## 📄 License
MIT License
