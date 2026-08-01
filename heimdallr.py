#!/usr/bin/env python3
"""
Heimdallr v2 - Host-based Intrusion Detection
Watches auth logs, syslog, and network connections for signs of
backdoor activity, brute force, and reverse shell patterns.

No external dependencies required.
"""

import re
import os
import sys
import json
import time
import datetime
import subprocess
import collections
import threading
from typing import Optional

# ---------------------------------------------------------------------------
# CONFIG
# ---------------------------------------------------------------------------

AUTH_LOGS  = ["/var/log/auth.log", "/var/log/secure"]
SYS_LOGS   = ["/var/log/syslog", "/var/log/messages"]
CHECK_INTERVAL   = 5    # seconds between network scans
BRUTE_WINDOW     = 60   # seconds to look back for brute force
BRUTE_THRESHOLD  = 5    # failed logins to trigger alert
REPORT_FILE      = "heimdallr_report.json"

# CRON process names — session opens from these are whitelisted to INFO
CRON_PROCS = {"cron", "crond", "CRON", "anacron"}

# Ports that should never have unexpected listeners
SUSPICIOUS_PORTS = {
    4444,   # Metasploit default
    6200,   # vsftpd backdoor
    1234,   # common reverse shell
    5555,   # Android Meterpreter
    9001,   # common C2
    31337,  # classic "elite" backdoor port
}

# Processes that should not be making outbound connections
SUSPICIOUS_PROCESSES = {
    "python", "python3", "nc", "ncat", "netcat",
    "bash", "sh", "dash", "perl", "ruby"
}

# Known Meterpreter/backdoor behavioral signatures in ss/netstat output
METERPRETER_SIGNATURES = [
    r"ESTABLISHED.*:4444",
    r"ESTABLISHED.*:6200",
    r"ESTABLISHED.*:5555",
    r"LISTEN.*:4444",
    r"LISTEN.*:6200",
]

# Syslog service names that are always expected — suppress INFO noise
EXPECTED_SERVICES = {
    "rsyslog", "cron", "ssh", "systemd-logind",
    "systemd-tmpfiles-clean", "phpsessionclean",
    "xfconfd", "dbus", "NetworkManager",
}

# ---------------------------------------------------------------------------
# COLORS
# ---------------------------------------------------------------------------

class C:
    RESET  = "\033[0m"
    RED    = "\033[31m"
    YELLOW = "\033[33m"
    GREEN  = "\033[32m"
    CYAN   = "\033[36m"
    BOLD   = "\033[1m"

LEVELS = {
    "INFO": f"{C.GREEN}[INFO]{C.RESET}",
    "WARN": f"{C.YELLOW}[WARN]{C.RESET}",
    "CRIT": f"{C.RED}{C.BOLD}[CRIT]{C.RESET}",
}

# ---------------------------------------------------------------------------
# ALERT ENGINE
# ---------------------------------------------------------------------------

findings     = []
alerted_ports: set = set()   # deduplicate port alerts across scans
_findings_lock = threading.Lock()

def alert(level: str, source: str, msg: str, detail: Optional[str] = None):
    ts  = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    tag = LEVELS.get(level, "[????]")
    print(f"{tag} {ts} [{source}] {msg}")
    if detail:
        print(f"       {C.CYAN}{detail}{C.RESET}")
    with _findings_lock:
        findings.append({
            "level":     level,
            "source":    source,
            "timestamp": ts,
            "message":   msg,
            "detail":    detail,
        })

# ---------------------------------------------------------------------------
# AUTH LOG PATTERNS
# ---------------------------------------------------------------------------

AUTH_PATTERNS = {
    "failed_login": re.compile(
        r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
    ),
    "accepted_login": re.compile(
        r"Accepted (?:password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+)"
    ),
    "sudo_cmd": re.compile(
        r"sudo:.*COMMAND=(.*)"
    ),
    "new_user": re.compile(
        r"new user: name=(\S+)"
    ),
    "passwd_change": re.compile(
        r"password changed for (\S+)"
    ),
    "auth_failure": re.compile(
        r"authentication failure.*user=(\S+)"
    ),
    "session_opened": re.compile(
        r"session opened for user (\S+)"
    ),
    "session_opened_by": re.compile(
        r"session opened for user (\S+) by (\S+)"
    ),
}

# ---------------------------------------------------------------------------
# SYSLOG PATTERNS
# ---------------------------------------------------------------------------

SYSLOG_PATTERNS = {
    "new_service": re.compile(
        r"systemd\[1\]: Started (.+?)(?:\s+-\s+.+)?$"
    ),
    "service_failed": re.compile(
        r"systemd\[1\]: (.+?): Failed"
    ),
    "cron_cmd": re.compile(
        r"CRON\[\d+\]: \(.+?\) CMD \((.+)\)"
    ),
    "usb_device": re.compile(
        r"usb \S+: New USB device found, idVendor=(\S+), idProduct=(\S+)"
    ),
    "usb_product": re.compile(
        r"usb \S+: Product: (.+)"
    ),
    "nic_link_change": re.compile(
        r"(\w+): NIC Link is (Up|Down)"
    ),
    "kernel_error": re.compile(
        r"kernel: .*(error|fail|oops|panic|killed)", re.IGNORECASE
    ),
    "oom_kill": re.compile(
        r"kernel:.*[Oo]ut of [Mm]emory|oom.kill"
    ),
}

# ---------------------------------------------------------------------------
# LOG DISCOVERY
# ---------------------------------------------------------------------------

def find_log(paths: list) -> Optional[str]:
    for path in paths:
        if os.path.exists(path):
            return path
    return None

# ---------------------------------------------------------------------------
# AUTH LOG MONITOR
# ---------------------------------------------------------------------------

def monitor_auth_log(log_path: str):
    """Tail auth log and detect suspicious patterns."""
    failed:        dict = collections.defaultdict(list)
    accepted_ips:  dict = collections.defaultdict(set)

    alert("INFO", "AUTH", f"Watching {log_path}")

    try:
        with open(log_path, "r", errors="ignore") as f:
            f.seek(0, 2)
            while True:
                line = f.readline()
                if not line:
                    time.sleep(CHECK_INTERVAL)
                    continue

                line = line.strip()
                now  = time.time()

                # Skip CRON-generated session noise
                is_cron = any(proc in line for proc in CRON_PROCS)

                # Failed login — brute force detection
                m = AUTH_PATTERNS["failed_login"].search(line)
                if m:
                    user, ip = m.group(1), m.group(2)
                    failed[ip] = [
                        t for t in failed[ip]
                        if now - t < BRUTE_WINDOW
                    ] + [now]
                    count = len(failed[ip])
                    level = "CRIT" if count >= BRUTE_THRESHOLD else "WARN"
                    alert(level, "AUTH",
                          f"Failed login from {ip} as '{user}' ({count} in {BRUTE_WINDOW}s)",
                          detail=line)
                    continue

                # Successful login — flag new IPs
                m = AUTH_PATTERNS["accepted_login"].search(line)
                if m:
                    user, ip = m.group(1), m.group(2)
                    if ip not in accepted_ips[user]:
                        accepted_ips[user].add(ip)
                        alert("WARN", "AUTH",
                              f"Successful login: user='{user}' from NEW IP {ip}",
                              detail=line)
                    else:
                        alert("INFO", "AUTH",
                              f"Successful login: user='{user}' from {ip}")
                    continue

                # Sudo command
                m = AUTH_PATTERNS["sudo_cmd"].search(line)
                if m:
                    alert("WARN", "AUTH",
                          f"Sudo command: {m.group(1).strip()}",
                          detail=line)
                    continue

                # New user account — always CRIT
                m = AUTH_PATTERNS["new_user"].search(line)
                if m:
                    alert("CRIT", "AUTH",
                          f"New user account created: {m.group(1)}",
                          detail=line)
                    continue

                # Password change
                m = AUTH_PATTERNS["passwd_change"].search(line)
                if m:
                    alert("WARN", "AUTH",
                          f"Password changed for: {m.group(1)}",
                          detail=line)
                    continue

                # Auth failure (PAM level)
                m = AUTH_PATTERNS["auth_failure"].search(line)
                if m:
                    alert("WARN", "AUTH",
                          f"PAM authentication failure for: {m.group(1)}",
                          detail=line)
                    continue

                # Session opened — demote CRON sessions to INFO
                m = AUTH_PATTERNS["session_opened"].search(line)
                if m:
                    user = m.group(1)
                    if is_cron:
                        alert("INFO", "AUTH",
                              f"CRON session opened for: {user}")
                    else:
                        alert("INFO", "AUTH",
                              f"Session opened for: {user}",
                              detail=line)

    except PermissionError:
        print(f"{C.RED}[ERROR]{C.RESET} Cannot read {log_path} — run with sudo.")
        sys.exit(1)

# ---------------------------------------------------------------------------
# SYSLOG MONITOR
# ---------------------------------------------------------------------------

def monitor_syslog(log_path: str):
    """Tail syslog and detect service, USB, and kernel events."""
    alert("INFO", "SYS", f"Watching {log_path}")
    last_usb_product: Optional[str] = None

    try:
        with open(log_path, "r", errors="ignore") as f:
            f.seek(0, 2)
            while True:
                line = f.readline()
                if not line:
                    time.sleep(CHECK_INTERVAL)
                    continue

                line = line.strip()

                # CRON command execution — INFO only
                m = SYSLOG_PATTERNS["cron_cmd"].search(line)
                if m:
                    alert("INFO", "SYS",
                          f"Cron executed: {m.group(1)[:80]}")
                    continue

                # New service started
                m = SYSLOG_PATTERNS["new_service"].search(line)
                if m:
                    svc = m.group(1).strip()
                    # Suppress known expected services
                    if not any(exp in svc.lower() for exp in EXPECTED_SERVICES):
                        alert("WARN", "SYS",
                              f"Unexpected service started: {svc}",
                              detail=line)
                    continue

                # Service failed
                m = SYSLOG_PATTERNS["service_failed"].search(line)
                if m:
                    alert("WARN", "SYS",
                          f"Service failed: {m.group(1).strip()}",
                          detail=line)
                    continue

                # USB device connected — capture product name from next line
                m = SYSLOG_PATTERNS["usb_product"].search(line)
                if m:
                    last_usb_product = m.group(1).strip()
                    continue

                m = SYSLOG_PATTERNS["usb_device"].search(line)
                if m:
                    vendor, product = m.group(1), m.group(2)
                    name = last_usb_product or "unknown"
                    alert("WARN", "SYS",
                          f"USB device connected: {name} (vendor={vendor} product={product})",
                          detail=line)
                    last_usb_product = None
                    continue

                # NIC link state change
                m = SYSLOG_PATTERNS["nic_link_change"].search(line)
                if m:
                    iface, state = m.group(1), m.group(2)
                    level = "WARN" if state == "Down" else "INFO"
                    alert(level, "SYS",
                          f"Network interface {iface} link is {state}",
                          detail=line)
                    continue

                # OOM kill
                m = SYSLOG_PATTERNS["oom_kill"].search(line)
                if m:
                    alert("CRIT", "SYS",
                          "Kernel OOM killer triggered — process killed due to memory pressure",
                          detail=line)
                    continue

                # General kernel error
                m = SYSLOG_PATTERNS["kernel_error"].search(line)
                if m:
                    alert("WARN", "SYS",
                          f"Kernel error/warning detected",
                          detail=line[:120])

    except PermissionError:
        print(f"{C.RED}[ERROR]{C.RESET} Cannot read {log_path} — run with sudo.")

# ---------------------------------------------------------------------------
# NETWORK MONITOR
# ---------------------------------------------------------------------------

def get_connections() -> list:
    try:
        r = subprocess.run(["ss", "-tnp"],
                           capture_output=True, text=True, timeout=5)
        return r.stdout.splitlines()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        try:
            r = subprocess.run(["netstat", "-tnp"],
                               capture_output=True, text=True, timeout=5)
            return r.stdout.splitlines()
        except Exception:
            return []

def get_listening_ports() -> list:
    try:
        r = subprocess.run(["ss", "-tlnp"],
                           capture_output=True, text=True, timeout=5)
        return r.stdout.splitlines()
    except Exception:
        return []

def check_meterpreter_signatures(connections: list):
    for line in connections:
        for sig in METERPRETER_SIGNATURES:
            if re.search(sig, line):
                alert("CRIT", "NET",
                      "Meterpreter/backdoor signature detected",
                      detail=line.strip())

def check_suspicious_ports(listening: list):
    port_re = re.compile(r":(\d+)\s")
    for line in listening:
        m = port_re.search(line)
        if m:
            port = int(m.group(1))
            if port in SUSPICIOUS_PORTS and port not in alerted_ports:
                alerted_ports.add(port)
                alert("CRIT", "NET",
                      f"Suspicious listener on port {port} — known backdoor/C2 port",
                      detail=line.strip())

def check_suspicious_processes(connections: list):
    for line in connections:
        low = line.lower()
        for proc in SUSPICIOUS_PROCESSES:
            if proc in low and "ESTABLISHED" in line:
                alert("WARN", "NET",
                      f"Suspicious process '{proc}' has established network connection",
                      detail=line.strip())

def check_reverse_tcp(connections: list):
    port_re      = re.compile(r"ESTABLISHED\s+\S+:(\d+)\s*$")
    standard_ports = {22, 80, 443, 8080, 8443, 53, 25, 587, 993, 143}
    for line in connections:
        m = port_re.search(line)
        if m:
            port = int(m.group(1))
            if port not in standard_ports and port > 1024:
                alert("WARN", "NET",
                      f"Outbound connection on non-standard port {port} — possible reverse shell",
                      detail=line.strip())

def monitor_network():
    alert("INFO", "NET", "Starting network monitor")
    seen_ports: set = set()
    port_re = re.compile(r":(\d+)\s")

    while True:
        connections = get_connections()
        listening   = get_listening_ports()

        check_meterpreter_signatures(connections)
        check_suspicious_ports(listening)
        check_suspicious_processes(connections)
        check_reverse_tcp(connections)

        current_ports: set = set()
        for line in listening:
            m = port_re.search(line)
            if m:
                current_ports.add(int(m.group(1)))

        new_ports = current_ports - seen_ports
        if seen_ports and new_ports:
            for port in new_ports:
                alert("WARN", "NET",
                      f"New listening port appeared: {port}",
                      detail=f"Port {port} was not present in previous scan")
        seen_ports = current_ports

        time.sleep(CHECK_INTERVAL)

# ---------------------------------------------------------------------------
# REPORT
# ---------------------------------------------------------------------------

def write_report():
    with _findings_lock:
        snap = list(findings)

    report = {
        "generated":      datetime.datetime.now().isoformat(),
        "total_findings": len(snap),
        "critical":       sum(1 for f in snap if f["level"] == "CRIT"),
        "warnings":       sum(1 for f in snap if f["level"] == "WARN"),
        "info":           sum(1 for f in snap if f["level"] == "INFO"),
        "findings":       snap,
    }
    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"\n{C.CYAN}[HEIMDALLR]{C.RESET} Report written to {REPORT_FILE}")
    print(f"  Total findings : {report['total_findings']}")
    print(f"  Critical       : {report['critical']}")
    print(f"  Warnings       : {report['warnings']}")
    print(f"  Info           : {report['info']}")

# ---------------------------------------------------------------------------
# ENTRY POINT
# ---------------------------------------------------------------------------

def main():
    print(f"""
{C.CYAN}{C.BOLD}
╦ ╦╔═╗╦╔╦╗╔╦╗╔═╗╦  ╦  ╦═╗
╠═╣║╣ ║║║║ ║║╠═╣║  ║  ╠╦╝
╩ ╩╚═╝╩╩ ╩═╩╝╩ ╩╩═╝╩═╝╩╚═
{C.RESET}
Heimdallr v2 — Host Intrusion Detection
Watching the gate. Nothing passes unnoticed.
""")

    auth_path = find_log(AUTH_LOGS)
    sys_path  = find_log(SYS_LOGS)

    if not auth_path:
        print(f"{C.YELLOW}[WARN]{C.RESET} No auth log found.")
    if not sys_path:
        print(f"{C.YELLOW}[WARN]{C.RESET} No syslog found.")

    threads = []

    # Network monitor
    t = threading.Thread(target=monitor_network, daemon=True)
    t.start()
    threads.append(t)

    # Syslog monitor (if available)
    if sys_path:
        t = threading.Thread(target=monitor_syslog, args=(sys_path,), daemon=True)
        t.start()
        threads.append(t)

    try:
        if auth_path:
            monitor_auth_log(auth_path)   # blocks in main thread
        else:
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        print(f"\n{C.CYAN}[HEIMDALLR]{C.RESET} Shutting down...")
        write_report()
        sys.exit(0)

if __name__ == "__main__":
    main()