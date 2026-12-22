"""Parsers: read log files and turn every line into a LogEvent.

    LogParser            base class: reads the file, skips broken lines (inheritance)
     `-- WebLogParser    Apache / Nginx access log (also our honeypot)

A subclass only writes its own parse_line(): a new log format is just a new class.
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
    """Look at the first 10 lines of a file and return the parser for it."""
    with open(path, "r", encoding="utf-8", errors="replace") as file:
        lines = [line for line in file.readlines()[:10] if line.strip()]
    if not lines:
        raise UnknownFormatError(f"{path} is empty")
    if any(is_valid_ip(line.split()[0]) and '"' in line for line in lines):
        return WebLogParser()
    raise UnknownFormatError(f"cannot recognise the format of {path}")
