"""SIEMEngine (stores events, runs the rules, answers questions) and
LiveMonitor (watches a log file while it grows)."""

import os
import time

import models
from algorithms import merge_sort, top_n
from models import is_valid_ip
from parsers import choose_parser


class SIEMEngine:
    """The brain of the program."""

    def __init__(self, rules):
        """rules: the list of DetectionRule objects to run."""
        self.rules = rules      # list of DetectionRule objects
        self.events = []        # all events, always sorted by time
        self.alerts = []        # result of the last run_detection()
        self.files = []         # names of the loaded files
        self.bad_lines = 0      # broken lines that were skipped

    def load_file(self, path, parser=None):
        """Read a log file and add its events. Returns (events, errors)."""
        parser = parser or choose_parser(path)
        events, errors = parser.parse_file(path)
        self.add_events(events)
        self.files.append(os.path.basename(path))
        self.bad_lines += len(errors)
        return events, errors

    def add_events(self, new_events):
        """Add events and keep the list sorted by time."""
        self.events = merge_sort(self.events + new_events, key=lambda event: event.timestamp)

    def run_detection(self):
        """Run every rule; return the alerts, most dangerous first."""
        alerts = []
        for rule in self.rules:
            alerts.extend(rule.check(self.events))      # each rule checks in its own way
        self.alerts = merge_sort(alerts, key=lambda alert: (-alert.score(), alert.timestamp))
        return self.alerts

    def top_attackers(self, n=5):
        """The n IPs with the most failed login attempts."""
        counts = {}
        for event in self.events:
            if event.event_type in (models.LOGIN_FAILED, models.INVALID_USER) and event.ip:
                counts[event.ip] = counts.get(event.ip, 0) + 1
        return top_n(counts, n)

    def events_per_hour(self, event_type):
        """24 numbers: how many events happened in each hour."""
        hours = [0] * 24
        for event in self.events:
            if event.event_type == event_type:
                hours[event.timestamp.hour] += 1
        return hours

    def alerts_by_severity(self):
        """{severity: number of alerts}."""
        counts = {level: 0 for level in models.SEVERITY_LEVELS}
        for alert in self.alerts:
            counts[alert.severity] += 1
        return counts

    def search_ip(self, ip):
        """(events, alerts) of one IP."""
        ip = ip.strip()
        if not is_valid_ip(ip):
            raise ValueError(f"'{ip}' is not a valid IP address")
        return ([event for event in self.events if event.ip == ip],
                [alert for alert in self.alerts if alert.ip == ip])

    def search_user(self, user):
        """All events of one username."""
        user = user.strip().lower()
        if user == "":
            raise ValueError("username cannot be empty")
        return [event for event in self.events if (event.user or "").lower() == user]

    def summary(self):
        """The main numbers for the dashboard."""
        types = [event.event_type for event in self.events]
        return {"Log files loaded": len(self.files),
                "Events": len(self.events),
                "Broken lines skipped": self.bad_lines,
                "Different IP addresses": len({event.ip for event in self.events if event.ip}),
                "Failed logins": types.count(models.LOGIN_FAILED),
                "Successful logins": types.count(models.LOGIN_SUCCESS),
                "Web requests": types.count(models.WEB_REQUEST),
                "Alerts": len(self.alerts)}


class LiveMonitor:
    """Watches a log file and shows new alerts as soon as new lines are written."""

    def __init__(self, engine, path, parser=None, show=print, show_events=False, on_alert=None):
        """engine: a SIEMEngine with rules; path: the log file to watch."""
        self.engine = engine
        self.path = path
        self.parser = parser
        self.show = show                # print, or list.append in the tests
        self.show_events = show_events  # also print every new event
        self.on_alert = on_alert        # called with every new alert (e.g. block the IP)
        self.lines_done = 0             # lines already read
        self.reported = set()           # (attack, ip) pairs already shown
        self.new_events = []            # events found in the last check

    def read_new_lines(self):
        """Only the lines added since the last call."""
        try:
            with open(self.path, "r", encoding="utf-8", errors="replace") as file:
                lines = file.readlines()
        except FileNotFoundError:
            return []                   # file not created yet: wait
        if len(lines) < self.lines_done:            # file was emptied: start again
            self.lines_done, self.engine.events, self.reported = 0, [], set()
        if lines and not lines[-1].endswith("\n"):
            lines = lines[:-1]          # half-written line: leave it for next time
        new_lines = lines[self.lines_done:]
        self.lines_done = len(lines)
        return new_lines

    def check_new_lines(self, lines):
        """Parse new lines, run the rules again, return only NEW alerts."""
        if not lines:
            return []
        self.parser = self.parser or choose_parser(self.path)
        self.new_events, errors = self.parser.parse_lines(lines)
        self.engine.add_events(self.new_events)
        new_alerts = []
        for alert in self.engine.run_detection():
            if (alert.kind, alert.ip) not in self.reported:     # do not repeat an alert
                self.reported.add((alert.kind, alert.ip))
                new_alerts.append(alert)
        return new_alerts

    def run(self, rounds=None):
        """Check the file every second until Ctrl+C (or `rounds` times in tests).
        Like 'tail -f', old lines are skipped: only what happens from now on counts."""
        self.read_new_lines()
        self.show(f"Watching {self.path} - press Ctrl+C to stop.")
        total = done = 0
        try:
            while rounds is None or done < rounds:
                self.new_events = []
                alerts = self.check_new_lines(self.read_new_lines())
                for event in self.new_events if self.show_events else []:
                    self.show(f"  > {event.ip:<15} {event.message}"
                              + (f"  (user: {event.user})" if event.user else ""))
                for alert in alerts:
                    self.show("  ALERT " + str(alert))
                    if self.on_alert:
                        self.on_alert(alert)
                total += len(alerts)
                done += 1
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        self.show(f"Stopped. {total} alert(s), {len(self.engine.events)} events seen.")
        return total
