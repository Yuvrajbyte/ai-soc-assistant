"""
Parser for Ubuntu /var/log/auth.log (sshd-session lines).

Supports two real-world formats:
1. Modern (Ubuntu 22.04+/systemd-journald): ISO timestamps, sshd-session[PID]
2. Legacy (older syslog, Debian/pre-journald Ubuntu): "Mon  D HH:MM:SS" timestamps, sshd[PID], including the "invalid user X" variant

Extracts structured login attempts (timestamp, username, source IP,
port, outcome) from raw syslog lines. Ignores unrelated lines
(sudo, CRON, systemd-logind, PAM noise, etc.).
"""

import re
from dataclasses import dataclass
from datetime import datetime


# Modern format:
# 2026-11-05T20:14:30.618348+00:00 ubuntu-victim sshd-session[2804]: Failed password for labuser from 192.168.56.101 port 52656
MODERN_SSH_LOGIN_PATTERN = re.compile(
    r"^(?P<timestamp>\S+)\s+"
    r"(?P<host>\S+)\s+"
    r"sshd-session\[\d+\]:\s+"
    r"(?P<outcome>Failed|Accepted)\s+password\s+"
    r"for\s+(?:invalid user\s+)?(?P<username>\S+)\s+"
    r"from\s+(?P<source_ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"port\s+(?P<port>\d+)"
)

# Legacy format (no year in the timestamp, since classic syslog never
# includes one; we infer it separately):
# Nov  5 09:14:02 webserver01 sshd[3321]: Failed password for admin from 203.0.113.55 port 51000 ssh2
# Nov  5 09:14:15 webserver01 sshd[3323]: Failed password for invalid user root from 203.0.113.55 port 51002 ssh2
LEGACY_SSH_LOGIN_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"sshd\[\d+\]:\s+"
    r"(?P<outcome>Failed|Accepted)\s+password\s+"
    r"for\s+(?:invalid user\s+)?(?P<username>\S+)\s+"
    r"from\s+(?P<source_ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"port\s+(?P<port>\d+)"
)


@dataclass
class LoginAttempt:
    timestamp: datetime
    username: str
    source_ip: str
    port: int
    outcome: str  # "Failed" or "Accepted"


def _parse_legacy_timestamp(raw: str, assumed_year: int) -> datetime:
    """
    Classic syslog timestamps have no year (e.g. "Nov  5 09:14:02").
    We assume a year explicitly, since guessing wrong silently would
    corrupt any time-based analysis (windowing, correlation, labeling).
    """
    normalized = re.sub(r"\s+", " ", raw.strip())  # collapse "Nov  5" -> "Nov 5"
    dt = datetime.strptime(f"{assumed_year} {normalized}", "%Y %b %d %H:%M:%S")
    return dt


def parse_line(line: str, assumed_year: int = 2026) -> LoginAttempt | None:
    """
    Parse a single auth.log line, trying the modern format first, then
    the legacy format. Returns None if neither matches (most lines in
    a real auth.log are unrelated to SSH logins, and that's expected).

    assumed_year is only used for legacy-format lines (which carry no
    year); it has no effect on modern ISO-timestamp lines.
    """
    match = MODERN_SSH_LOGIN_PATTERN.search(line)
    if match:
        return LoginAttempt(
            timestamp=datetime.fromisoformat(match.group("timestamp")),
            username=match.group("username"),
            source_ip=match.group("source_ip"),
            port=int(match.group("port")),
            outcome=match.group("outcome"),
        )

    match = LEGACY_SSH_LOGIN_PATTERN.search(line)
    if match:
        return LoginAttempt(
            timestamp=_parse_legacy_timestamp(match.group("timestamp"), assumed_year),
            username=match.group("username"),
            source_ip=match.group("source_ip"),
            port=int(match.group("port")),
            outcome=match.group("outcome"),
        )

    return None


def parse_log_file(path: str, assumed_year: int = 2026) -> list[LoginAttempt]:
    """Parse an entire auth.log file and return all login attempts found."""
    attempts = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            attempt = parse_line(line, assumed_year=assumed_year)
            if attempt is not None:
                attempts.append(attempt)
    return attempts


if __name__ == "__main__":
    import sys

    log_path = sys.argv[1] if len(sys.argv) > 1 else "data/raw/auth.log"
    results = parse_log_file(log_path)

    print(f"Parsed {len(results)} login attempts from {log_path}\n")
    for attempt in results[:10]:
        print(attempt)

    failed = sum(1 for a in results if a.outcome == "Failed")
    accepted = sum(1 for a in results if a.outcome == "Accepted")
    print(f"\nFailed: {failed}, Accepted: {accepted}")