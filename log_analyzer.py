"""
log_analyzer.py
Parses authentication logs for signs of brute-force attempts or
suspicious login activity. Supports both Debian/Ubuntu-style
(/var/log/auth.log) and RHEL/CentOS-style (/var/log/secure) paths.

Requires read access to the log — typically needs sudo.
"""

import re
import os
from collections import Counter

LOG_PATHS = ["/var/log/auth.log", "/var/log/secure"]

FAILED_LOGIN_RE = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
)
ACCEPTED_LOGIN_RE = re.compile(
    r"Accepted password for (\S+) from (\d+\.\d+\.\d+\.\d+)"
)

BRUTE_FORCE_THRESHOLD = 5  # failed attempts from one IP to flag as brute force


def _find_log_file() -> str | None:
    for path in LOG_PATHS:
        if os.path.isfile(path):
            return path
    return None


def analyze_logs() -> dict:
    log_path = _find_log_file()
    if not log_path:
        return {"error": "No auth log found (checked auth.log, secure)", "risk_summary": "N/A"}

    if not os.access(log_path, os.R_OK):
        return {"error": f"No read permission for {log_path} — try sudo", "risk_summary": "N/A"}

    failed_by_ip = Counter()
    failed_by_user = Counter()
    accepted_logins = []

    try:
        with open(log_path, "r", errors="ignore") as f:
            for line in f:
                failed = FAILED_LOGIN_RE.search(line)
                if failed:
                    user, ip = failed.groups()
                    failed_by_ip[ip] += 1
                    failed_by_user[user] += 1
                    continue

                accepted = ACCEPTED_LOGIN_RE.search(line)
                if accepted:
                    user, ip = accepted.groups()
                    accepted_logins.append({"user": user, "ip": ip})
    except PermissionError:
        return {"error": f"Permission denied reading {log_path}", "risk_summary": "N/A"}

    brute_force_ips = [
        {"ip": ip, "attempts": count}
        for ip, count in failed_by_ip.items()
        if count >= BRUTE_FORCE_THRESHOLD
    ]
    brute_force_ips.sort(key=lambda x: x["attempts"], reverse=True)

    return {
        "log_file": log_path,
        "total_failed_attempts": sum(failed_by_ip.values()),
        "unique_failed_source_ips": len(failed_by_ip),
        "top_targeted_usernames": failed_by_user.most_common(5),
        "suspected_brute_force_ips": brute_force_ips,
        "successful_logins": accepted_logins[-10:],  # most recent 10
        "risk_summary": (
            f"HIGH — {len(brute_force_ips)} IP(s) show brute-force patterns"
            if brute_force_ips else "LOW — no brute-force pattern detected"
        ),
    }
