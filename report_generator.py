"""
report_generator.py
Takes the combined results dict from main.py and writes a report to
the reports/ directory, either as plain text or a styled HTML file
(via Jinja2). Filenames are timestamped so repeated runs don't overwrite.
"""

import os
import json
from datetime import datetime
from jinja2 import Template

REPORTS_DIR = "reports"

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Security Audit Report — {{ meta.hostname }}</title>
<style>
  body { font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 2rem; }
  h1 { color: #38bdf8; }
  h2 { color: #38bdf8; border-bottom: 1px solid #334155; padding-bottom: 4px; margin-top: 2rem; }
  .meta { color: #94a3b8; margin-bottom: 2rem; }
  .risk-LOW { color: #4ade80; font-weight: bold; }
  .risk-MEDIUM { color: #facc15; font-weight: bold; }
  .risk-HIGH { color: #f87171; font-weight: bold; }
  table { border-collapse: collapse; width: 100%; margin-top: 0.5rem; }
  th, td { border: 1px solid #334155; padding: 6px 10px; text-align: left; font-size: 0.9rem; }
  th { background: #1e293b; }
  .empty { color: #64748b; font-style: italic; }
  code { background: #1e293b; padding: 2px 6px; border-radius: 4px; }
</style>
</head>
<body>
  <h1>Linux Security Audit Report</h1>
  <div class="meta">
    Host: <code>{{ meta.hostname }}</code> &nbsp;|&nbsp;
    Generated: {{ meta.timestamp }} &nbsp;|&nbsp;
    Ran as root: {{ meta.ran_as_root }}
  </div>

  {% if permissions %}
  <h2>File Permissions</h2>
  <p>Risk: <span class="risk-{{ permissions.risk_summary.split(' ')[0] }}">{{ permissions.risk_summary }}</span></p>
  <p>World-writable files: {{ permissions.world_writable_files|length }}</p>
  <p>SUID files: {{ permissions.suid_files|length }}</p>
  <p>SGID files: {{ permissions.sgid_files|length }}</p>
  {% if permissions.sensitive_file_issues %}
  <table><tr><th>Sensitive File</th><th>Issue</th></tr>
  {% for f in permissions.sensitive_file_issues %}
    <tr><td>{{ f.path }}</td><td>{{ f.actual|default(f.error) }} (expected max {{ f.expected_max|default('n/a') }})</td></tr>
  {% endfor %}
  </table>
  {% endif %}
  {% endif %}

  {% if ports %}
  <h2>Open Ports</h2>
  <p>Risk: <span class="risk-{{ ports.risk_summary.split(' ')[0] }}">{{ ports.risk_summary }}</span></p>
  {% if ports.open_ports %}
  <table><tr><th>Port</th><th>Service</th><th>Risky?</th></tr>
  {% for p in ports.open_ports %}
    <tr><td>{{ p.port }}</td><td>{{ p.service }}</td><td>{{ "YES" if p.risky else "no" }}</td></tr>
  {% endfor %}
  </table>
  {% else %}<p class="empty">No open ports found.</p>{% endif %}
  {% endif %}

  {% if processes %}
  <h2>Processes</h2>
  <p>Risk: <span class="risk-{{ processes.risk_summary.split(' ')[0] }}">{{ processes.risk_summary }}</span></p>
  <p>Total processes: {{ processes.total_processes }}</p>
  <p>Unexpected root processes: {{ processes.suspicious_root_processes|length }}</p>
  <p>Deleted-executable processes: {{ processes.deleted_executable_processes|length }}</p>
  {% endif %}

  {% if logs %}
  <h2>Authentication Logs</h2>
  {% if logs.error %}
  <p class="empty">{{ logs.error }}</p>
  {% else %}
  <p>Risk: <span class="risk-{{ logs.risk_summary.split(' ')[0] }}">{{ logs.risk_summary }}</span></p>
  <p>Total failed logins: {{ logs.total_failed_attempts }}</p>
  {% if logs.suspected_brute_force_ips %}
  <table><tr><th>IP</th><th>Failed Attempts</th></tr>
  {% for b in logs.suspected_brute_force_ips %}
    <tr><td>{{ b.ip }}</td><td>{{ b.attempts }}</td></tr>
  {% endfor %}
  </table>
  {% endif %}
  {% endif %}
  {% endif %}

</body>
</html>
"""


def _text_report(results: dict) -> str:
    lines = [
        "LINUX SECURITY AUDIT REPORT",
        "=" * 40,
        f"Host: {results['meta']['hostname']}",
        f"Generated: {results['meta']['timestamp']}",
        f"Ran as root: {results['meta']['ran_as_root']}",
        "",
    ]
    for section, data in results.items():
        if section == "meta":
            continue
        lines.append(f"--- {section.upper()} ---")
        lines.append(json.dumps(data, indent=2, default=str))
        lines.append("")
    return "\n".join(lines)


def generate_report(results: dict, fmt: str = "html") -> str:
    """Write results to reports/ and return the file path."""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    if fmt == "html":
        template = Template(HTML_TEMPLATE)
        html = template.render(
            meta=results["meta"],
            permissions=results.get("permissions"),
            ports=results.get("ports"),
            processes=results.get("processes"),
            logs=results.get("logs"),
        )
        path = os.path.join(REPORTS_DIR, f"audit_report_{stamp}.html")
        with open(path, "w") as f:
            f.write(html)
    else:
        path = os.path.join(REPORTS_DIR, f"audit_report_{stamp}.txt")
        with open(path, "w") as f:
            f.write(_text_report(results))

    return path
