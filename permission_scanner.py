"""
permission_scanner.py
Audits filesystem permissions for common misconfigurations:
  - World-writable files/directories (anyone can modify them)
  - SUID / SGID binaries (run with owner/group privileges — a classic
    privilege-escalation vector if misused or unnecessary)
  - Weak permissions on sensitive files (/etc/passwd, /etc/shadow, SSH keys)

This module only reads metadata via os.stat() — it never modifies files.
"""

import os
import stat

# Directories to walk for world-writable / SUID checks.
# Kept narrow on purpose: walking the whole filesystem is slow and noisy.
SCAN_DIRS = ["/etc", "/usr/bin", "/usr/local/bin", "/usr/sbin", "/bin", "/sbin"]

# Files whose permissions matter a lot; expected max mode is given.
SENSITIVE_FILES = {
    "/etc/passwd": 0o644,
    "/etc/shadow": 0o640,
    "/etc/sudoers": 0o440,
    "/etc/ssh/sshd_config": 0o600,
}


def _is_world_writable(mode: int) -> bool:
    return bool(mode & stat.S_IWOTH)


def _has_suid(mode: int) -> bool:
    return bool(mode & stat.S_ISUID)


def _has_sgid(mode: int) -> bool:
    return bool(mode & stat.S_ISGID)


def scan_permissions() -> dict:
    """Walk SCAN_DIRS looking for risky permission bits, then check
    sensitive files individually. Returns a dict of findings."""
    world_writable = []
    suid_files = []
    sgid_files = []
    unreadable = 0

    for base in SCAN_DIRS:
        if not os.path.isdir(base):
            continue
        for root, dirs, files in os.walk(base, topdown=True, followlinks=False):
            for name in files:
                path = os.path.join(root, name)
                try:
                    st = os.lstat(path)  # lstat: don't follow symlinks
                except (PermissionError, FileNotFoundError, OSError):
                    unreadable += 1
                    continue

                mode = st.st_mode
                if _is_world_writable(mode):
                    world_writable.append(path)
                if _has_suid(mode):
                    suid_files.append(path)
                if _has_sgid(mode):
                    sgid_files.append(path)

    # Check sensitive files against their expected max permission
    sensitive_findings = []
    for path, expected_max in SENSITIVE_FILES.items():
        if not os.path.exists(path):
            continue
        try:
            actual = stat.S_IMODE(os.stat(path).st_mode)
            if actual & ~expected_max:  # bits set beyond what's expected
                sensitive_findings.append({
                    "path": path,
                    "actual": oct(actual),
                    "expected_max": oct(expected_max),
                })
        except PermissionError:
            sensitive_findings.append({"path": path, "error": "permission denied reading stat"})

    return {
        "world_writable_files": world_writable,
        "suid_files": suid_files,
        "sgid_files": sgid_files,
        "sensitive_file_issues": sensitive_findings,
        "unreadable_count": unreadable,
        "risk_summary": _summarize(world_writable, suid_files, sensitive_findings),
    }


def _summarize(world_writable, suid_files, sensitive_findings) -> str:
    score = len(world_writable) * 2 + len(suid_files) + len(sensitive_findings) * 3
    if score == 0:
        return "LOW — no obvious permission issues found"
    if score < 10:
        return "MEDIUM — a few items worth reviewing"
    return "HIGH — multiple risky permissions found, review immediately"
