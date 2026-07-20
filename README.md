# Linux System Security Auditing Tool

A capstone project combining a modular Linux security auditor (Python)
with an educational buffer-overflow demonstration (C) explaining classic
memory-corruption vulnerabilities and modern OS/compiler defenses.

## Features

- **Permission Scanner** — finds world-writable files, SUID/SGID binaries,
  and misconfigured sensitive files (`/etc/passwd`, `/etc/shadow`, etc.)
- **Port Scanner** — checks localhost for open TCP ports on common services
- **Process Scanner** — flags unexpected root processes, processes running
  from deleted executables, and high-resource processes
- **Log Analyzer** — parses SSH auth logs for brute-force login patterns
- **Report Generator** — produces a styled HTML (or plain text) report
- **Buffer Overflow Demo** — isolated C example + writeup of the
  vulnerability class and its modern mitigations

## Installation

```bash
git clone <your-repo-url> Linux-Security-Auditor
cd Linux-Security-Auditor
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
# Full audit (recommended: run with sudo for complete permission/log coverage)
sudo python3 main.py

# Run a single module
python3 main.py --module ports

# Output as plain text instead of HTML
sudo python3 main.py --format text
```

Reports are written to `reports/audit_report_<timestamp>.html` (or `.txt`).

## Module overview

| File | Responsibility |
|---|---|
| `main.py` | CLI entry point; runs modules and hands results to the report generator |
| `permission_scanner.py` | Walks key system directories via `os.walk`/`os.stat` for risky permission bits |
| `port_scanner.py` | Threaded TCP connect scan of localhost against a common-ports list |
| `process_scanner.py` | Uses `psutil` to inspect running processes for suspicious patterns |
| `log_analyzer.py` | Regex-parses `/var/log/auth.log` (or `/var/log/secure`) for brute-force attempts |
| `report_generator.py` | Renders results into an HTML (Jinja2) or plain-text report |

## Buffer overflow demo

See [`buffer_overflow_demo/README.md`](buffer_overflow_demo/README.md).
Build and run only inside an isolated VM/container — it intentionally
disables some compiler protections to make the vulnerability observable.

## Notes

- Every scanner module is **read-only** — nothing here modifies system
  state, patches configuration, or touches remote hosts.
- Root privileges only affect *coverage* (which files/logs are readable),
  never what the tool does with that access.
  