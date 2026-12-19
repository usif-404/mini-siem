"""Parsers: read log files and turn every line into a LogEvent.

    LogParser            base class: reads the file, skips broken lines (inheritance)
     |-- SSHLogParser    Linux auth.log (SSH logins)
     `-- WebLogParser    Apache / Nginx access log (also our honeypot)

Each subclass only writes its own parse_line() (polymorphism).
"""

from datetime import datetime
from urllib.parse import unquote_plus

import models
from models import LogEvent, is_valid_ip


class LogParseError(Exception):
    """One line of a log cannot be understood."""


class UnknownFormatError(Exception):
    """We cannot tell which kind of log a file is."""


class LogParser:
    """Base class for all parsers."""

    name = "generic"

    def parse_line(self, line):
        """Turn one line into a LogEvent (or None). Every subclass writes its own."""
        raise NotImplementedError

    def parse_lines(self, lines):
        """Parse many lines. A broken line is saved in errors and we continue."""
        events, errors = [], []
        for number, line in enumerate(lines, start=1):
            if line.strip() == "":
                continue
            try:
                event = self.parse_line(line.strip())
                if event is not None:
                    events.append(event)
            except LogParseError as error:
                errors.append(f"line {number}: {error}")
        return events, errors

    def parse_file(self, path):
        """Read a file and parse all its lines. Returns (events, errors)."""
        with open(path, "r", encoding="utf-8", errors="replace") as file:
            return self.parse_lines(file.readlines())


# (start of the sshd message, event type, position of the username, description)
SSH_PATTERNS = [
    ("Failed password for invalid user", models.LOGIN_FAILED, 5, "failed login (unknown user)"),
    ("Failed password for", models.LOGIN_FAILED, 3, "failed login"),
    ("Accepted", models.LOGIN_SUCCESS, 3, "successful login"),
    ("Invalid user", models.INVALID_USER, 2, "unknown username"),
]


class SSHLogParser(LogParser):
    """Linux auth.log, for example:
    Dec 10 03:14:07 web01 sshd[811]: Failed password for root from 1.2.3.4 port 52314 ssh2
    """

    name = "ssh"

    def __init__(self, year=None):
        """auth.log dates have no year, so we choose one here."""
        self.year = year or datetime.now().year     # auth.log dates have no year

    def parse_line(self, line):
        """Turn one auth.log line into a LogEvent (or None)."""
        words = line.split()                        # also handles "Dec  1" (two spaces)
        if len(words) < 6:
            raise LogParseError("line too short")
        date_text = " ".join(words[:3])             # "Dec 10 03:14:07"
        try:
            timestamp = datetime.strptime(f"{self.year} {date_text}", "%Y %b %d %H:%M:%S")
        except ValueError:
            raise LogParseError(f"bad date '{date_text}'")
        if not words[4].startswith("sshd"):         # other programs are ignored
            return None
        message = words[5:]
        text = " ".join(message)
        for start, event_type, user_position, description in SSH_PATTERNS:
            if text.startswith(start):
                return LogEvent(timestamp, self.name, event_type, ip=ip_after_from(message),
                                user=message[user_position], message=description)
        return None


def ip_after_from(words):
    """Return the word after "from" (the attacker's IP)."""
    if "from" not in words or words.index("from") + 1 >= len(words):
        raise LogParseError("no IP address found")
    ip = words[words.index("from") + 1]
    if not is_valid_ip(ip):
        raise LogParseError("invalid IP address")
    return ip


def decode_url(url):
    """Attackers hide attacks with URL codes (%27 = '), so we decode them first."""
    return unquote_plus(url)


class WebLogParser(LogParser):
    """Web server access log, for example:
    203.0.113.9 - - [10/Dec/2026:03:15:01 +0000] "GET /index.php?id=1 HTTP/1.1" 200 512 "-" "Mozilla/5.0"
    """

    name = "web"

    def parse_line(self, line):
        """Turn one access-log line into a LogEvent."""
        parts = line.split('"')     # [ip + time, request, status, ..., user agent]
        if len(parts) < 3 or "[" not in parts[0] or "]" not in parts[0]:
            raise LogParseError("not a web log line")
        ip = parts[0].split()[0]
        if not is_valid_ip(ip):
            raise LogParseError("invalid IP address")
        try:
            time_text = parts[0].split("[")[1].split("]")[0].split()[0]   # 10/Dec/2026:03:15:01
            timestamp = datetime.strptime(time_text, "%d/%b/%Y:%H:%M:%S")
        except (ValueError, IndexError):
            raise LogParseError("bad date")
        request, status = parts[1].split(), parts[2].split()
        if len(request) < 2 or not status or not status[0].isdigit():
            raise LogParseError("bad request or status code")
        method, url, status_code = request[0], request[1], int(status[0])
        extra = {"method": method, "url": url, "decoded_url": decode_url(url),
                 "status": status_code, "user_agent": parts[5] if len(parts) > 5 else ""}

        # Login form (the honeypot writes "POST /login?user=NAME"). 302 = login worked.
        if method == "POST" and url.startswith("/login"):
            user = decode_url(url.split("user=", 1)[1]) if "user=" in url else ""
            if status_code == 302:
                return LogEvent(timestamp, self.name, models.LOGIN_SUCCESS, ip=ip,
                                user=user or "(empty)", message="successful website login", extra=extra)
            return LogEvent(timestamp, self.name, models.LOGIN_FAILED, ip=ip,
                            user=user or "(empty)", message="failed website login", extra=extra)

        return LogEvent(timestamp, self.name, models.WEB_REQUEST, ip=ip,
                        message=f"{method} {url} -> {status_code}", extra=extra)


def choose_parser(path):
    """Look at the first 10 lines of a file and return the right parser."""
    with open(path, "r", encoding="utf-8", errors="replace") as file:
        lines = [line for line in file.readlines()[:10] if line.strip()]
    if not lines:
        raise UnknownFormatError(f"{path} is empty")
    if any("sshd[" in line for line in lines):
        return SSHLogParser()
    if any(is_valid_ip(line.split()[0]) and '"' in line for line in lines):
        return WebLogParser()
    raise UnknownFormatError(f"cannot recognise the format of {path}")
