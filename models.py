"""The two main classes (LogEvent and Alert) and IP helpers."""

# Event types as constants: a typo becomes an error instead of a silent bug.
LOGIN_FAILED = "LOGIN_FAILED"
LOGIN_SUCCESS = "LOGIN_SUCCESS"
INVALID_USER = "INVALID_USER"
WEB_REQUEST = "WEB_REQUEST"
EVENT_TYPES = [LOGIN_FAILED, LOGIN_SUCCESS, INVALID_USER, WEB_REQUEST]

# Severity name -> number (bigger = more dangerous).
SEVERITY_LEVELS = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


class LogEvent:
    """One security event. Every parser turns its lines into this class,
    so the rules work the same way for every log format."""

    def __init__(self, timestamp, source, event_type, ip=None, user=None, message="", extra=None):
        """Create an event; raises ValueError for an unknown event type."""
        if event_type not in EVENT_TYPES:
            raise ValueError("Unknown event type: " + str(event_type))
        self.timestamp = timestamp
        self.source = source            # "ssh" or "web"
        self.event_type = event_type
        self.ip = ip
        self.user = user
        self.message = message
        self.extra = extra or {}        # url, status code, user agent...

    def __str__(self):
        """Return the event as one readable line."""
        return (f"[{self.timestamp:%Y-%m-%d %H:%M:%S}] {self.source:<7} {self.event_type:<15} "
                f"ip={self.ip} user={self.user} {self.message}")


class Alert:
    """A warning produced by a detection rule."""

    def __init__(self, rule_name, severity, ip, description, timestamp, evidence=None, kind=None):
        """Create an alert; raises ValueError for an unknown severity."""
        severity = severity.upper()
        if severity not in SEVERITY_LEVELS:
            raise ValueError("Invalid severity: " + severity)
        self.rule_name = rule_name
        self.severity = severity
        self.ip = ip
        self.description = description
        self.timestamp = timestamp
        self.evidence = evidence or []  # the events that caused the alert
        self.kind = kind or rule_name   # exact attack, e.g. "SQL Injection"

    def score(self):
        """Severity as a number from 1 (LOW) to 4 (CRITICAL)."""
        return SEVERITY_LEVELS[self.severity]

    def __str__(self):
        """Return the alert as one readable line."""
        return (f"[{self.severity:<8}] {self.timestamp:%Y-%m-%d %H:%M:%S} {self.rule_name:<20} "
                f"{str(self.ip or '-'):<16} {self.description}")


def ip_to_int(ip):
    """Turn "10.0.0.5" into one integer (base 256), so IPs compare correctly:
    as text "10.0.0.9" > "10.0.0.10", as numbers it is smaller."""
    parts = ip.strip().split(".") if isinstance(ip, str) else []
    if len(parts) != 4 or not all(part.isdigit() and int(part) <= 255 for part in parts):
        raise ValueError(f"Invalid IP address: {ip}")
    number = 0
    for part in parts:
        number = number * 256 + int(part)
    return number


def is_valid_ip(ip):
    """True if ip is a valid IPv4 address."""
    try:
        ip_to_int(ip)
        return True
    except ValueError:
        return False
