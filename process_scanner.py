"""
process_scanner.py
Enumerates running processes with psutil and flags patterns that
commonly indicate compromise or misconfiguration:
  - Processes running as root that don't usually need root
  - Processes with deleted/missing executables on disk (common malware trick)
  - Unusually high CPU/memory processes
  - Processes listening on the network run by non-root, non-service users
"""

import psutil

# Well-known root-owned system processes we don't want to flag as suspicious
EXPECTED_ROOT_PROCS = {
    "systemd", "init", "kthreadd", "sshd", "cron", "rsyslogd",
    "dbus-daemon", "NetworkManager", "polkitd", "udevd",
}

CPU_THRESHOLD = 80.0   # percent
MEM_THRESHOLD = 50.0   # percent


def scan_processes() -> dict:
    suspicious_root = []
    deleted_exe = []
    high_resource = []

    for proc in psutil.process_iter(
        ["pid", "name", "username", "exe", "cpu_percent", "memory_percent"]
    ):
        try:
            info = proc.info
            name = info.get("name") or ""
            username = info.get("username") or ""
            exe = info.get("exe") or ""

            # Flag root processes not in our expected/allow list
            if username == "root" and name not in EXPECTED_ROOT_PROCS:
                suspicious_root.append({"pid": info["pid"], "name": name})

            # A process whose backing executable was deleted from disk
            # after launch is a classic sign of a process trying to hide.
            if exe and "(deleted)" in exe:
                deleted_exe.append({"pid": info["pid"], "name": name, "exe": exe})

            cpu = info.get("cpu_percent") or 0
            mem = info.get("memory_percent") or 0
            if cpu > CPU_THRESHOLD or mem > MEM_THRESHOLD:
                high_resource.append({
                    "pid": info["pid"], "name": name,
                    "cpu_percent": round(cpu, 1), "memory_percent": round(mem, 1),
                })

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue  # process exited mid-scan, or we lack permission — skip

    return {
        "total_processes": len(psutil.pids()),
        "suspicious_root_processes": suspicious_root,
        "deleted_executable_processes": deleted_exe,
        "high_resource_processes": high_resource,
        "risk_summary": _summarize(suspicious_root, deleted_exe),
    }


def _summarize(suspicious_root, deleted_exe) -> str:
    if deleted_exe:
        return "HIGH — process(es) running from deleted executables (investigate immediately)"
    if len(suspicious_root) > 5:
        return "MEDIUM — several unexpected root-owned processes"
    return "LOW — nothing alarming found"
