# Heimdallr
Host-based Intrusion Detection

Heimdallr is a lightweight, dependency-free host-based intrusion detection tool for Linux. It watches your auth log, syslog, and network connections in real time, alerting on suspicious activity and writing a structured JSON report when it shuts down.

Built as the defensive counterpart to an offensive security lab - every attack technique studied became a detection rule.

------------------------------------------------------------------------------------------------
What It Detects
Authentication threats
  * Brute force login attempts (sliding window, configurable threshold)
  * Successful logins from new/unseen IP addresses
  * PAM authentication failures
  * Sudo command execution
  * New user account creation
  * Password changes

Network threats
  * Meterppreter and reverse shell signatures on known C@ ports (4444, 6200, 5555, and others)
  * Unexpected processes making outbound network connections
  * New listening ports appearing mid-session
  * Outbound connections on non-standard ports - possible reverse shell activitiy

System events
  * Unexpected services starting
  * USB devices being connected
  * Network interface link state changes
  * Kernel OOM kills and error conditions
  * Cron job execution (logged as INFO, not noise)

-------------------------------------------------------------------------------------------------
Requirements
  * Linux (tested on Keli Linux)
  * Python 3.8+
  * No external dependencies - pure Python stdlib only
  * ss or netstat available (both included in most distress)
  * Root access to read /var/log/auth.log and /var/log/syslog

NOTE: Heimdallr has not been tested on macOS or Windows. It relies on Linux-specific log paths and system tools. It may work on other Unix-based systems with minor path adjustments, but this is not guaranteed.

--------------------------------------------------------------------------------------------------
Installation

  git clone https://github.com/Hrafn1377/Heimdallr.git
  cd Heimdallr

  That's it. No pip, no virtualenv, no setup.py
  If your system doesn't have rsyslog running (common on fresh Kali installs), install it first or Heimdallr will run in network only mode:

  sudo apt install rsyslog -y
  sudo systemctl enable rsyslog
  sudo systemctl start rsyslog

--------------------------------------------------------------------------------------------------
Usage:

sudo python3 Heimdallr.py

Root is required to read the system logs. Heimdallr will warn you if it can't find a log file and fall back to monitoring what it can.

Press Ctrl+C to stop. A JSON report is written to heimdallr_report.json in the current directory on shutdown.

--------------------------------------------------------------------------------------------------
Output

Terminal output is color-coded by severity:

Level	        Colour	           Meaning
[INFO]	       Green	    Normal system activity worth logging
[WARN]	       Yellow	    Suspicious but not confirmed malicious
[CRIT]	        Red	      High confidence threat indicator

Example output:
[INFO] 2026-07-31 20:08:21 [NET] Starting network monitor
[INFO] 2026-07-31 20:08:21 [AUTH] Watching /var/log/auth.log
[CRIT] 2026-07-31 20:11:43 [NET] Suspicious listener on port 4444 — known backdoor/C2 port
       LISTEN 0  256  192.168.xx.x:4444  0.0.0.0:*  users:(("ruby",pid=14743,fd=9))

The JSON report contains all findings with timestamps, source, severity, and raw log detail for each event.

--------------------------------------------------------------------------------------------------
Configuration
At the top of Heimdallr.py you'll find the config block. Adjustable without touching the detection logic:

python
CHECK_INTERVAL  = 5     # seconds between network scans
BRUTE_WINDOW    = 60    # seconds to look back for brute force
BRUTE_THRESHOLD = 5     # failed logins before CRIT alert

SUSPICIOUS_PORTS = {4444, 6200, 1234, 5555, 9001, 31337}
SUSPICIOUS_PROCESSES = {"python", "python3", "nc", "ncat", ...}
EXPECTED_SERVICES = {"rsyslog", "cron", "ssh", ...}

--------------------------------------------------------------------------------------------------
Background:
Heimdallr was built alongside the ZTM Complete Ethical Hacking Bootcamp as a practical exercise in defensive thinking. Each offensive technique covered in the course -- vsftpd backdoors, Meterpreter sessions, reverse TCP handlers -- became a detection signature. The goal was to understand attacks well enough to detect them, not just execute them.

Named after the Norge god, Heimdal, who watching the Bifröst and lets nothing pass unnoticed. Felt appropriate.

Roadmap
 Deduplicate auth log session noise more aggressively
 Timestamp parser for ISO 8601 log format (Kali rsyslog default)
 Optional whitelist file for known-good processes and ports
 Persistent state across runs (don't re-alert on already-seen IPs)
 Meterpreter traffic pattern analysis (beacon interval detection)
 Package as a proper installable Python module

License
MIT





















