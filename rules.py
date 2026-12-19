"""Detection rules: each rule looks at all events and returns a list of alerts.

All rules inherit from DetectionRule and write their own check() method.
The engine calls check() on every rule (polymorphism), so a new detection
is just a new class.
"""

from datetime import timedelta

import models
from algorithms import binary_search, merge_sort
from models import Alert, ip_to_int, is_valid_ip

# ---- Settings: change these numbers to make the rules more or less strict ----
BRUTE_FORCE_LIMIT = 5          # failed logins ...
BRUTE_FORCE_MINUTES = 5        # ... within this many minutes
COMPROMISE_FAILURES = 5        # failures before a success that look suspicious
COMPROMISE_MINUTES = 30
ENUMERATION_USERS = 5          # different usernames tried by one IP
BLACKLIST_FILE = "data/blacklist.txt"


def check_positive(value, name):
    """A rule setting must be a whole number bigger than 0."""
    if type(value) is not int or value <= 0:
        raise ValueError(f"{name} must be a positive whole number, not {value!r}")
    return value


def group_by_ip(events, event_types):
    """{ip: [events of that ip, sorted by time]} for the given event types."""
    groups = {}
    for event in events:
        if event.event_type in event_types and event.ip is not None:
            groups.setdefault(event.ip, []).append(event)
    return {ip: merge_sort(group, key=lambda e: e.timestamp) for ip, group in groups.items()}


def max_in_window(events, window):
    """Sliding window: the most events inside any time window -> (count, first index).
    Each event enters and leaves the window once, so this is O(n) not O(n^2)."""
    best_count, best_start, start = 0, 0, 0
    for end in range(len(events)):
        while events[end].timestamp - events[start].timestamp > window:
            start += 1                              # window too long: move the left edge
        if end - start + 1 > best_count:
            best_count, best_start = end - start + 1, start
    return best_count, best_start


class DetectionRule:
    """Base class for all rules."""

    name = "Rule"
    severity = "LOW"
    description = ""

    def check(self, events):
        """Return a list of Alerts. Every subclass writes its own version."""
        raise NotImplementedError


class BruteForceRule(DetectionRule):
    """Many failed logins from one IP in a short time."""

    name = "Brute Force"
    severity = "HIGH"
    description = f"{BRUTE_FORCE_LIMIT}+ failed logins from one IP within {BRUTE_FORCE_MINUTES} min"

    def __init__(self, limit=BRUTE_FORCE_LIMIT, minutes=BRUTE_FORCE_MINUTES):
        """limit failures within minutes -> alert."""
        self.limit = check_positive(limit, "limit")
        self.window = timedelta(minutes=check_positive(minutes, "minutes"))

    def check(self, events):
        """Check the failed logins of every IP with a sliding window."""
        alerts = []
        for ip, failures in group_by_ip(events, [models.LOGIN_FAILED]).items():
            count, start = max_in_window(failures, self.window)
            if count >= self.limit:
                severity = "CRITICAL" if count >= 4 * self.limit else self.severity
                users = sorted({event.user for event in failures if event.user})
                alerts.append(Alert(self.name, severity, ip,
                                    f"{count} failed logins in a short time (users: {', '.join(users[:5])})",
                                    failures[start].timestamp, failures))
        return alerts


class AccountCompromiseRule(DetectionRule):
    """A successful login right after many failed ones: the password was guessed."""

    name = "Account Compromise"
    severity = "CRITICAL"
    description = f"login succeeds after {COMPROMISE_FAILURES}+ failures from the same IP"

    def __init__(self, failures=COMPROMISE_FAILURES, minutes=COMPROMISE_MINUTES):
        """failures before a success within minutes -> alert."""
        self.failures = check_positive(failures, "failures")
        self.window = timedelta(minutes=check_positive(minutes, "minutes"))

    def check(self, events):
        """For each successful login, count the failures just before it."""
        alerts = []
        for ip, ip_events in group_by_ip(events, [models.LOGIN_FAILED, models.LOGIN_SUCCESS]).items():
            for i, login in enumerate(ip_events):
                if login.event_type != models.LOGIN_SUCCESS:
                    continue
                failures_before = [e for e in ip_events[:i] if e.event_type == models.LOGIN_FAILED
                                   and login.timestamp - e.timestamp <= self.window]
                if len(failures_before) >= self.failures:
                    alerts.append(Alert(self.name, self.severity, ip,
                                        f"login as '{login.user}' succeeded after {len(failures_before)} failures",
                                        login.timestamp, failures_before + [login]))
                    break                           # one alert per IP is enough
        return alerts


class UserEnumerationRule(DetectionRule):
    """One IP trying many different usernames."""

    name = "User Enumeration"
    severity = "MEDIUM"
    description = f"one IP tries {ENUMERATION_USERS}+ different usernames"

    def __init__(self, users=ENUMERATION_USERS):
        """users different usernames from one IP -> alert."""
        self.users = check_positive(users, "users")

    def check(self, events):
        """Use a set to count the different usernames of every IP."""
        alerts = []
        for ip, ip_events in group_by_ip(events, [models.LOGIN_FAILED, models.INVALID_USER]).items():
            usernames = {event.user for event in ip_events if event.user}     # a set: no repeats
            if len(usernames) >= self.users:
                alerts.append(Alert(self.name, self.severity, ip,
                                    f"tried {len(usernames)} usernames ({', '.join(sorted(usernames)[:6])}...)",
                                    ip_events[0].timestamp, ip_events))
        return alerts


class WebAttackRule(DetectionRule):
    """Known attack patterns inside web requests."""

    name = "Web Attack"
    severity = "HIGH"
    description = "SQL injection, XSS, path traversal or hacking tools in web requests"
    SIGNATURES = {     # attack name -> pieces of text that show this attack
        "SQL Injection": ["' or '1'='1", "union select", "sleep(", "information_schema", "or 1=1"],
        "Cross-Site Scripting": ["<script", "javascript:", "onerror="],
        "Path Traversal": ["../", "/etc/passwd"],
        "Command Injection": [";cat ", "|whoami", "&& whoami"],
    }
    HACKING_TOOLS = ["sqlmap", "nikto", "nmap", "gobuster", "dirbuster", "wpscan"]

    def find_attacks(self, event):
        """The attack names found in one web request."""
        url = event.extra.get("decoded_url", "").lower()
        agent = event.extra.get("user_agent", "").lower()
        found = [attack for attack, patterns in self.SIGNATURES.items()
                 if any(pattern in url for pattern in patterns)]
        if any(tool in agent for tool in self.HACKING_TOOLS):
            found.append("Hacking Tool")
        return found

    def check(self, events):
        """One alert per (IP, attack type), so the user is not flooded."""
        hits = {}                                   # (ip, attack) -> events
        for event in events:
            if "decoded_url" in event.extra:        # any web event
                for attack in self.find_attacks(event):
                    hits.setdefault((event.ip, attack), []).append(event)
        return [Alert(self.name, self.severity, ip,
                      f"{attack}: {len(evidence)} request(s), e.g. {evidence[0].extra['decoded_url'][:60]}",
                      evidence[0].timestamp, evidence, kind=attack)
                for (ip, attack), evidence in hits.items()]


class BlacklistRule(DetectionRule):
    """Activity from an IP on our list of known attackers."""

    name = "Threat Intel Match"
    severity = "HIGH"
    description = "IP is on the blacklist of known attackers (binary search)"

    def __init__(self, sorted_blacklist):
        """sorted_blacklist: SORTED list of IPs as numbers (see load_blacklist)."""
        self.blacklist = sorted_blacklist           # SORTED IPs as numbers

    def check(self, events):
        """Look up every different IP with binary search."""
        alerts = []
        for ip in dict.fromkeys(event.ip for event in events if event.ip):   # each IP once, in order
            if binary_search(self.blacklist, ip_to_int(ip)) != -1:
                related = [e for e in events if e.ip == ip]
                alerts.append(Alert(self.name, self.severity, ip,
                                    f"IP is on the blacklist ({len(related)} events)",
                                    related[0].timestamp, related))
        return alerts


def load_blacklist(path):
    """Read the blacklist (one IP per line, # = comment) -> SORTED list of numbers."""
    with open(path, "r", encoding="utf-8") as file:
        lines = [line.split("#")[0].strip() for line in file]
    return merge_sort([ip_to_int(line) for line in lines if is_valid_ip(line)])


def create_rules(blacklist_path=BLACKLIST_FILE):
    """One object of every rule -> (rules, warnings). A missing blacklist is only a warning."""
    rules = [BruteForceRule(), AccountCompromiseRule(), UserEnumerationRule(), WebAttackRule()]
    warnings = []
    try:
        rules.append(BlacklistRule(load_blacklist(blacklist_path)))
    except FileNotFoundError:
        warnings.append(f"blacklist file '{blacklist_path}' not found - blacklist rule is off")
    return rules, warnings
