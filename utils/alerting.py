"""
Alerting — Slack webhook and Email (SMTP) notifications
Sends alerts for high/critical findings to SOC team
"""

import json
import smtplib
import os
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
from typing import Dict
from urllib import request as urllib_request

try:
    import yaml
    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False


DEFAULT_CONFIG = {
    "alerting": {
        "slack": {
            "enabled": False,
            "webhook_url": "",
            "min_severity": "high",
        },
        "email": {
            "enabled": False,
            "smtp_host": "smtp.gmail.com",
            "smtp_port": 587,
            "sender": "",
            "password": "",
            "recipients": [],
            "min_severity": "critical",
        }
    }
}


class Alerter:

    def __init__(self, config_path: str = "config/config.yaml"):
        self.config = self._load_config(config_path)

    def _load_config(self, config_path: str) -> dict:
        if os.path.isfile(config_path) and YAML_AVAILABLE:
            try:
                with open(config_path, "r") as f:
                    return yaml.safe_load(f)
            except Exception:
                pass
        return DEFAULT_CONFIG

    def send_slack(self, result: Dict):
        """Send Slack alert via webhook for high/critical findings."""
        slack_cfg = self.config.get("alerting", {}).get("slack", {})
        webhook_url = slack_cfg.get("webhook_url", "")

        if not webhook_url:
            print("[WARN] Slack webhook URL not configured in config/config.yaml")
            return

        findings = result.get("findings", [])
        high_critical = [f for f in findings if f.get("severity") in ("high", "critical")]

        if not high_critical:
            return

        summary = result.get("summary", {})
        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"🚨 SOC Alert — {summary.get('critical', 0)} Critical, {summary.get('high', 0)} High"
                }
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*File:*\n{result['meta'].get('file', 'N/A')}"},
                    {"type": "mrkdwn", "text": f"*Log Type:*\n{result['meta'].get('log_type', 'N/A').title()}"},
                    {"type": "mrkdwn", "text": f"*Events Parsed:*\n{result['meta'].get('total_events', 0):,}"},
                    {"type": "mrkdwn", "text": f"*Time:*\n{datetime.now().strftime('%Y-%m-%d %H:%M')}"},
                ]
            },
            {"type": "divider"},
        ]

        for f in high_critical[:5]:  # Limit to 5 per Slack message
            sev_emoji = "🔴" if f.get("severity") == "critical" else "🟠"
            blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"{sev_emoji} *{f.get('type')}*\n"
                        f"• Technique: `{f.get('technique')}` — {f.get('tactic')}\n"
                        f"• User: `{f.get('user', 'N/A')}` | IP: `{f.get('source_ip', 'N/A')}`\n"
                        f"• {f.get('detail', '')}"
                    )
                }
            })

        payload = json.dumps({"blocks": blocks}).encode("utf-8")

        try:
            req = urllib_request.Request(
                webhook_url,
                data=payload,
                headers={"Content-Type": "application/json"}
            )
            with urllib_request.urlopen(req, timeout=10) as resp:
                if resp.status == 200:
                    print(f"[INFO] Slack alert sent — {len(high_critical)} findings")
                else:
                    print(f"[WARN] Slack returned HTTP {resp.status}")
        except Exception as e:
            print(f"[ERROR] Slack alert failed: {e}")

    def send_email(self, result: Dict):
        """Send email alert via SMTP for critical findings."""
        email_cfg = self.config.get("alerting", {}).get("email", {})
        recipients = email_cfg.get("recipients", [])
        sender = email_cfg.get("sender", "")

        if not recipients or not sender:
            print("[WARN] Email not configured in config/config.yaml")
            return

        findings = result.get("findings", [])
        critical = [f for f in findings if f.get("severity") == "critical"]

        if not critical:
            return

        summary = result.get("summary", {})

        # Build HTML email body
        html_rows = ""
        for f in critical:
            html_rows += f"""
            <tr>
                <td style="color:#c0392b;font-weight:bold">CRITICAL</td>
                <td>{f.get('type', '')}</td>
                <td><code>{f.get('technique', '')}</code></td>
                <td>{f.get('user', 'N/A')}</td>
                <td>{f.get('source_ip', 'N/A')}</td>
                <td>{f.get('detail', '')[:100]}</td>
            </tr>"""

        html_body = f"""
        <html><body>
        <h2 style="color:#c0392b">🚨 SOC Critical Alert</h2>
        <p><b>File:</b> {result['meta'].get('file', 'N/A')}<br>
        <b>Time:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}<br>
        <b>Critical findings:</b> {summary.get('critical', 0)}</p>
        <table border="1" cellpadding="6" style="border-collapse:collapse;font-size:13px">
            <tr style="background:#2c3e50;color:white">
                <th>Severity</th><th>Type</th><th>Technique</th>
                <th>User</th><th>Source IP</th><th>Detail</th>
            </tr>
            {html_rows}
        </table>
        <p style="color:#7f8c8d;font-size:12px">Generated by SOC Log Analyser — Lookup World SOC Lab</p>
        </body></html>"""

        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"[CRITICAL] SOC Alert — {summary.get('critical', 0)} critical findings"
        msg["From"] = sender
        msg["To"] = ", ".join(recipients)
        msg.attach(MIMEText(html_body, "html"))

        try:
            with smtplib.SMTP(email_cfg.get("smtp_host", "smtp.gmail.com"),
                              email_cfg.get("smtp_port", 587)) as server:
                server.starttls()
                server.login(sender, email_cfg.get("password", ""))
                server.sendmail(sender, recipients, msg.as_string())
            print(f"[INFO] Email alert sent to {', '.join(recipients)}")
        except Exception as e:
            print(f"[ERROR] Email alert failed: {e}")
