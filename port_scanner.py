"""
port_scanner.py
Scans localhost for open TCP ports using raw sockets — no external
dependencies, no third-party scanning libraries. This checks YOUR OWN
machine's exposed services; it does not scan remote hosts.

Threaded for speed across the common-ports list.
"""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

TARGET_HOST = "127.0.0.1"
CONNECT_TIMEOUT = 0.5  # seconds

# Common service ports worth checking on a workstation/server
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-Alt", 27017: "MongoDB",
}

# Ports that are especially risky to find open on a general-purpose machine
RISKY_IF_OPEN = {23, 21, 445, 3389}


def _check_port(port: int) -> bool:
    """Return True if the port accepts a TCP connection."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(CONNECT_TIMEOUT)
        try:
            return sock.connect_ex((TARGET_HOST, port)) == 0
        except socket.error:
            return False


def scan_ports() -> dict:
    """Scan all COMMON_PORTS concurrently and classify findings."""
    open_ports = []

    with ThreadPoolExecutor(max_workers=20) as pool:
        futures = {pool.submit(_check_port, p): p for p in COMMON_PORTS}
        for future in as_completed(futures):
            port = futures[future]
            if future.result():
                open_ports.append({
                    "port": port,
                    "service": COMMON_PORTS[port],
                    "risky": port in RISKY_IF_OPEN,
                })

    open_ports.sort(key=lambda p: p["port"])
    risky_open = [p for p in open_ports if p["risky"]]

    return {
        "open_ports": open_ports,
        "risky_open_ports": risky_open,
        "risk_summary": (
            f"HIGH — {len(risky_open)} risky service(s) exposed on localhost"
            if risky_open else
            f"LOW/MEDIUM — {len(open_ports)} open port(s), none flagged risky"
        ),
    }
