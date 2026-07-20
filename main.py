#!/usr/bin/env python3
"""
main.py — Linux System Security Auditing Tool
Entry point. Orchestrates each scanner module, collects results into
a single dict, and hands that dict to the report generator.

Usage:
    sudo python3 main.py                # run full audit
    sudo python3 main.py --module ports # run a single module
    python3 main.py --no-root-warn      # suppress the root-privilege notice
"""

import argparse
import sys
import os
from datetime import datetime

from permission_scanner import scan_permissions
from port_scanner import scan_ports
from process_scanner import scan_processes
from log_analyzer import analyze_logs
from report_generator import generate_report

# Modules that benefit from root (they still run without it, with reduced coverage)
ROOT_RECOMMENDED = {"permissions", "logs"}


def check_root(no_warn: bool) -> None:
    """Warn the user if running without root, since permission and log
    scanning are far less useful without elevated read access."""
    if os.geteuid() != 0 and not no_warn:
        print("[!] Not running as root — permission and log scans will be "
              "limited to files you can read.\n    Re-run with 'sudo' for a "
              "full audit.\n")


def run_all_modules() -> dict:
    """Run every scanner in sequence and collect results into one report dict."""
    results = {
        "meta": {
            "hostname": os.uname().nodename,
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "ran_as_root": os.geteuid() == 0,
        }
    }

    print("[*] Scanning file permissions...")
    results["permissions"] = scan_permissions()

    print("[*] Scanning open ports...")
    results["ports"] = scan_ports()

    print("[*] Scanning running processes...")
    results["processes"] = scan_processes()

    print("[*] Analyzing authentication logs...")
    results["logs"] = analyze_logs()

    return results


def run_single_module(name: str) -> dict:
    """Run just one module — useful for quick checks during development."""
    dispatch = {
        "permissions": scan_permissions,
        "ports": scan_ports,
        "processes": scan_processes,
        "logs": analyze_logs,
    }
    if name not in dispatch:
        print(f"[!] Unknown module '{name}'. Choose from: {list(dispatch)}")
        sys.exit(1)

    print(f"[*] Running module: {name}")
    return {
        "meta": {
            "hostname": os.uname().nodename,
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "ran_as_root": os.geteuid() == 0,
        },
        name: dispatch[name](),
    }


def main():
    parser = argparse.ArgumentParser(
        description="Linux System Security Auditing Tool"
    )
    parser.add_argument(
        "--module",
        choices=["permissions", "ports", "processes", "logs"],
        help="Run only one module instead of the full audit",
    )
    parser.add_argument(
        "--no-root-warn", action="store_true",
        help="Suppress the 'not running as root' warning",
    )
    parser.add_argument(
        "--format", choices=["text", "html"], default="html",
        help="Report output format (default: html)",
    )
    args = parser.parse_args()

    check_root(args.no_root_warn)

    results = run_single_module(args.module) if args.module else run_all_modules()

    report_path = generate_report(results, fmt=args.format)
    print(f"\n[+] Audit complete. Report saved to: {report_path}")


if __name__ == "__main__":
    main()
    