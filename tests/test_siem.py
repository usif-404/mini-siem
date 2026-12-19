"""Tests for Mini SIEM.   Run from the project folder:

    python -m unittest discover -s tests -v
"""

import os
import random
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta
from urllib.parse import urlencode

# Let Python find our modules (they are one folder up from this file).
PROJECT_FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_FOLDER)

import models                                                          # noqa: E402
import reports                                                         # noqa: E402
from algorithms import (StepCounter, binary_search, linear_search,     # noqa: E402
                        merge_sort, run_benchmark, selection_sort, top_n)
from engine import LiveMonitor, SIEMEngine                             # noqa: E402
from honeypot import block_ip, start_honeypot                          # noqa: E402
from models import Alert, LogEvent, ip_to_int, is_valid_ip             # noqa: E402
from parsers import (LogParseError, SSHLogParser, UnknownFormatError,  # noqa: E402
                     WebLogParser, choose_parser, decode_url)
from rules import (AccountCompromiseRule, BlacklistRule, BruteForceRule,  # noqa: E402
                   UserEnumerationRule, WebAttackRule, create_rules, max_in_window)

START = datetime(2026, 12, 10, 12, 0, 0)


def event(event_type, ip="1.2.3.4", user="root", seconds=0, extra=None):
    """Make a test event `seconds` after START."""
    return LogEvent(START + timedelta(seconds=seconds), "test", event_type,
                    ip=ip, user=user, extra=extra)


def failed_logins(count, ip="1.2.3.4", gap=10):
    """Make `count` failed logins from ip, `gap` seconds apart."""
    return [event(models.LOGIN_FAILED, ip, "root", i * gap) for i in range(count)]


class TestIP(unittest.TestCase):
    """ip_to_int and is_valid_ip."""

    def test_known_values(self):
        """Simple addresses give the expected numbers."""
        self.assertEqual(ip_to_int("0.0.0.0"), 0)
        self.assertEqual(ip_to_int("0.0.1.0"), 256)
        self.assertEqual(ip_to_int("255.255.255.255"), 2 ** 32 - 1)

    def test_numeric_order(self):
        """As numbers 10.0.0.9 comes before 10.0.0.10 (as text it would not)."""
        self.assertLess(ip_to_int("10.0.0.9"), ip_to_int("10.0.0.10"))

    def test_invalid_ips(self):
        """Bad addresses raise ValueError."""
        for bad in ["10.0.0", "10.0.0.256", "a.b.c.d", "", "1.2.3.4.5", "-1.2.3.4", 12345]:
            with self.subTest(ip=bad):
                with self.assertRaises(ValueError):
                    ip_to_int(bad)
                self.assertFalse(is_valid_ip(bad))


class TestAlgorithms(unittest.TestCase):
    """Our sorting and searching functions."""

    def test_merge_sort_random_lists(self):
        """merge_sort gives the same result as Python's sorted()."""
        rng = random.Random(1)
        for size in [0, 1, 2, 7, 100]:
            data = [rng.randint(-50, 50) for _ in range(size)]
            self.assertEqual(merge_sort(data), sorted(data))

    def test_merge_sort_keeps_input_and_order_of_equals(self):
        """The input list is not changed, and equal items keep their order."""
        data = [("b", 1), ("a", 1), ("c", 0)]
        result = merge_sort(data, key=lambda pair: pair[1])
        self.assertEqual(result, [("c", 0), ("b", 1), ("a", 1)])
        self.assertEqual(data, [("b", 1), ("a", 1), ("c", 0)])

    def test_selection_sort(self):
        """selection_sort works, also on an empty list."""
        self.assertEqual(selection_sort([5, -1, 3, 3, 0]), [-1, 0, 3, 3, 5])
        self.assertEqual(selection_sort([]), [])

    def test_binary_search(self):
        """binary_search finds every item and returns -1 for missing ones."""
        data = [1, 3, 5, 7, 9, 11]
        for index in range(len(data)):
            self.assertEqual(binary_search(data, data[index]), index)
        for missing in [0, 4, 12]:
            self.assertEqual(binary_search(data, missing), -1)
        self.assertEqual(binary_search([], 5), -1)

    def test_binary_search_is_fast(self):
        """In 1024 items binary search needs at most 11 comparisons (log2 1024 + 1)."""
        counter = StepCounter()
        binary_search(list(range(1024)), -1, counter=counter)
        self.assertLessEqual(counter.steps, 11)

    def test_linear_search(self):
        """linear_search checks every item when the target is missing."""
        counter = StepCounter()
        self.assertEqual(linear_search([4, 5, 6], 9, counter), -1)
        self.assertEqual(counter.steps, 3)
        self.assertEqual(linear_search([4, 5, 6], 5), 1)

    def test_top_n(self):
        """top_n orders by count, ties alphabetically, and rejects negative n."""
        counts = {"b": 2, "a": 2, "c": 5, "d": 1}
        self.assertEqual(top_n(counts, 3), [("c", 5), ("a", 2), ("b", 2)])
        self.assertEqual(top_n({}, 3), [])
        with self.assertRaises(ValueError):
            top_n(counts, -1)

    def test_benchmark(self):
        """Binary search beats linear search; bad sizes are rejected."""
        results = run_benchmark(sizes=(10, 50), searches=20)
        self.assertLess(results["binary_steps"][1], results["linear_steps"][1])
        with self.assertRaises(ValueError):
            run_benchmark(sizes=())
        with self.assertRaises(ValueError):
            run_benchmark(sizes=(10, -5))


class TestParsers(unittest.TestCase):
    """Reading the three log formats."""

    def setUp(self):
        """Create an SSH parser with a fixed year."""
        self.ssh = SSHLogParser(year=2026)

    def test_ssh_failed_login(self):
        """A failed login line becomes a LOGIN_FAILED event."""
        e = self.ssh.parse_line("Dec 10 03:14:07 web01 sshd[811]: Failed password for root "
                                "from 1.2.3.4 port 5 ssh2")
        self.assertEqual(e.event_type, models.LOGIN_FAILED)
        self.assertEqual((e.user, e.ip), ("root", "1.2.3.4"))
        self.assertEqual(e.timestamp, datetime(2026, 12, 10, 3, 14, 7))

    def test_ssh_invalid_user_and_success(self):
        """Unknown-user failures, successful logins and 'Dec  1' (two spaces)."""
        e = self.ssh.parse_line("Dec 10 03:14:07 web01 sshd[811]: Failed password for invalid "
                                "user admin from 1.2.3.4 port 5 ssh2")
        self.assertEqual(e.user, "admin")
        e = self.ssh.parse_line("Dec  1 08:01:22 web01 sshd[902]: Accepted publickey for alice "
                                "from 10.0.0.5 port 1 ssh2")
        self.assertEqual(e.event_type, models.LOGIN_SUCCESS)
        self.assertEqual(e.timestamp.day, 1)

    def test_ssh_broken_lines(self):
        """Broken lines raise LogParseError."""
        for line in ["garbage",
                     "Dec 99 25:61:00 web01 sshd[1]: Failed password for root from 1.2.3.4 port 1",
                     "Dec 10 03:14:07 web01 sshd[1]: Failed password for root from 999.1.1.1 port 1",
                     "Dec 10 03:14:07 web01 sshd[1]: Failed password for root"]:
            with self.subTest(line=line):
                with self.assertRaises(LogParseError):
                    self.ssh.parse_line(line)

    def test_broken_lines_do_not_stop_parsing(self):
        """One good line, one broken line, blank lines -> 1 event and 1 error."""
        lines = ["Dec 10 03:14:07 web01 sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2",
                 "broken line here", "", "   "]
        events, errors = self.ssh.parse_lines(lines)
        self.assertEqual((len(events), len(errors)), (1, 1))

    def test_other_programs_ignored(self):
        """Lines from programs we do not watch are ignored."""
        self.assertIsNone(self.ssh.parse_line("Dec 10 08:05:00 web01 CRON[77]: session opened"))

    def test_web_line(self):
        """A web line is read and %27 is decoded to '."""
        e = WebLogParser().parse_line('203.0.113.9 - - [10/Dec/2026:03:15:01 +0000] '
                                      '"GET /p?id=1%27%20OR%201=1 HTTP/1.1" 500 512 "-" "sqlmap/1.8"')
        self.assertEqual(e.ip, "203.0.113.9")
        self.assertEqual(e.extra["status"], 500)
        self.assertEqual(e.extra["decoded_url"], "/p?id=1' OR 1=1")
        self.assertEqual(e.extra["user_agent"], "sqlmap/1.8")

    def test_web_broken_line(self):
        """A line that is not a web log raises LogParseError."""
        with self.assertRaises(LogParseError):
            WebLogParser().parse_line("not a web log line")
        self.assertEqual(decode_url("%3Cscript%3E"), "<script>")

class TestFiles(unittest.TestCase):
    """Missing, empty and unknown files give clear errors, not crashes."""

    def setUp(self):
        """Make a temporary folder."""
        self.folder = tempfile.TemporaryDirectory()

    def tearDown(self):
        """Delete the temporary folder."""
        self.folder.cleanup()

    def make_file(self, name, text):
        """Write a file in the temporary folder and return its path."""
        path = os.path.join(self.folder.name, name)
        with open(path, "w", encoding="utf-8") as file:
            file.write(text)
        return path

    def test_missing_file(self):
        """A missing file raises FileNotFoundError."""
        with self.assertRaises(FileNotFoundError):
            SIEMEngine([]).load_file(os.path.join(self.folder.name, "nope.log"))

    def test_empty_and_unknown_files(self):
        """Empty or unknown files raise UnknownFormatError."""
        for text in ["", "hello\nworld\n"]:
            with self.assertRaises(UnknownFormatError):
                choose_parser(self.make_file("x.log", text))

    def test_broken_first_line(self):
        """A broken first line does not hide that the file is an auth.log."""
        path = self.make_file("auth.log", "%%% broken %%%\nDec 10 03:14:07 web01 sshd[1]: "
                                          "Failed password for root from 1.2.3.4 port 1 ssh2\n")
        self.assertIsInstance(choose_parser(path), SSHLogParser)

    def test_csv_export(self):
        """save_csv writes the alerts to a file (and creates the folder)."""
        alert = Alert("Brute Force", "HIGH", "1.2.3.4", "test", START)
        path = reports.save_csv([alert], os.path.join(self.folder.name, "sub", "a.csv"))
        with open(path, encoding="utf-8") as file:
            self.assertIn("Brute Force", file.read())


class TestRules(unittest.TestCase):
    """Each rule fires when it should and stays quiet when it should not."""

    def test_sliding_window(self):
        """One failure per minute -> at most 5 inside a 4-minute window."""
        count, start = max_in_window(failed_logins(10, gap=60), timedelta(minutes=4))
        self.assertEqual(count, 5)

    def test_brute_force(self):
        """5 quick failures -> alert; 4 -> nothing; 25 -> CRITICAL."""
        rule = BruteForceRule(limit=5, minutes=5)
        self.assertEqual(len(rule.check(failed_logins(5))), 1)
        self.assertEqual(rule.check(failed_logins(4)), [])
        self.assertEqual(rule.check(failed_logins(25, gap=1))[0].severity, "CRITICAL")

    def test_brute_force_slow_attack(self):
        """10 failures but 2 minutes apart never reach 5 in 5 minutes."""
        self.assertEqual(BruteForceRule().check(failed_logins(10, gap=120)), [])

    def test_bad_rule_settings(self):
        """Bad settings raise ValueError."""
        for bad in [0, -3, "5", 2.5, True]:
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    BruteForceRule(limit=bad)

    def test_account_compromise(self):
        """Success after 6 failures from the same IP -> alert; from another IP -> no."""
        rule = AccountCompromiseRule()
        same_ip = failed_logins(6) + [event(models.LOGIN_SUCCESS, seconds=100)]
        other_ip = failed_logins(6) + [event(models.LOGIN_SUCCESS, ip="5.6.7.8", seconds=100)]
        self.assertEqual(len(rule.check(same_ip)), 1)
        self.assertEqual(rule.check(other_ip), [])

    def test_user_enumeration(self):
        """5 different usernames -> alert; the same username 9 times -> no."""
        rule = UserEnumerationRule()
        different = [event(models.INVALID_USER, user=f"user{i}", seconds=i) for i in range(5)]
        same = [event(models.INVALID_USER, user="admin", seconds=i) for i in range(9)]
        self.assertEqual(len(rule.check(different)), 1)
        self.assertEqual(rule.check(same), [])

    def test_blacklist(self):
        """Only the IP that is on the blacklist gets an alert."""
        blacklist = sorted(ip_to_int(ip) for ip in ["9.9.9.9", "1.2.3.4", "200.1.1.1"])
        events = failed_logins(2) + [event(models.LOGIN_FAILED, ip="8.8.8.8")]
        alerts = BlacklistRule(blacklist).check(events)
        self.assertEqual([a.ip for a in alerts], ["1.2.3.4"])

    def test_web_attacks(self):
        """SQL injection and XSS are recognised; a normal request is clean."""
        rule = WebAttackRule()
        sqli = event(models.WEB_REQUEST, extra={"decoded_url": "/p?id=1 union select pass"})
        xss = event(models.WEB_REQUEST, extra={"decoded_url": "/s?q=<script>x</script>"})
        clean = event(models.WEB_REQUEST, extra={"decoded_url": "/products?id=4",
                                                 "user_agent": "Mozilla"})
        self.assertEqual(rule.find_attacks(sqli), ["SQL Injection"])
        self.assertEqual(rule.find_attacks(xss), ["Cross-Site Scripting"])
        self.assertEqual(rule.find_attacks(clean), [])

    def test_missing_blacklist_only_warns(self):
        """Without a blacklist file the other 4 rules still work."""
        rules, warnings = create_rules("no/such/file.txt")
        self.assertEqual((len(rules), len(warnings)), (4, 1))


class TestModels(unittest.TestCase):
    """LogEvent and Alert check their input."""

    def test_bad_values(self):
        """An unknown severity or event type raises ValueError."""
        with self.assertRaises(ValueError):
            Alert("x", "SUPER-BAD", "1.2.3.4", "d", START)
        with self.assertRaises(ValueError):
            LogEvent(START, "t", "HACKED")
        self.assertEqual(Alert("x", "high", None, "d", START).score(), 3)


class TestSampleData(unittest.TestCase):
    """The whole program on the sample logs in data/."""

    @classmethod
    def setUpClass(cls):
        """Load the three sample files once."""
        rules, warnings = create_rules(os.path.join(PROJECT_FOLDER, "data", "blacklist.txt"))
        cls.engine = SIEMEngine(rules)
        cls.engine.load_file(os.path.join(PROJECT_FOLDER, "data", "auth.log"), SSHLogParser(2026))
        cls.engine.load_file(os.path.join(PROJECT_FOLDER, "data", "access.log"))
        cls.alerts = cls.engine.run_detection()

    def test_all_hidden_attacks_found(self):
        """Every attack we hid in the sample data is detected."""
        found = set((alert.rule_name, alert.ip) for alert in self.alerts)
        for expected in [("Brute Force", "185.220.101.47"),
                         ("User Enumeration", "45.155.205.233"),
                         ("Account Compromise", "103.75.190.12"),
                         ("Threat Intel Match", "89.248.165.20"),
                         ("Web Attack", "203.0.113.66"),
                         ("Web Attack", "198.51.100.23"),
                         ("Web Attack", "192.0.2.77")]:
            with self.subTest(expected=expected):
                self.assertIn(expected, found)

    def test_no_false_alarms_for_staff(self):
        """Normal staff (10.0.0.x) and normal website visitors get no alerts."""
        normal = [a for a in self.alerts if a.ip.startswith("10.0.0.") or a.ip.startswith("198.18.")]
        self.assertEqual(normal, [])

    def test_sorted_results(self):
        """Alerts are most severe first and events are in time order."""
        scores = [alert.score() for alert in self.alerts]
        self.assertEqual(scores, sorted(scores, reverse=True))
        times = [e.timestamp for e in self.engine.events]
        self.assertEqual(times, sorted(times))

    def test_search(self):
        """search_ip finds the 60 brute-force events and rejects bad input."""
        events, alerts = self.engine.search_ip("185.220.101.47")
        self.assertEqual(len(events), 60)
        with self.assertRaises(ValueError):
            self.engine.search_ip("not-an-ip")
        with self.assertRaises(ValueError):
            self.engine.search_user("   ")


class TestHoneypot(unittest.TestCase):
    """Real HTTP requests against the honeypot website, then detection on its log."""

    def send(self, url, form=None):
        """Open a URL (POST if form is given). Returns the status code."""
        data = urlencode(form).encode() if form is not None else None
        try:
            with urllib.request.urlopen(url, data=data, timeout=5) as answer:
                return answer.status
        except urllib.error.HTTPError as error:       # 401 and 404 answers
            return error.code

    def test_login_lines_are_parsed(self):
        """'POST /login?user=x' lines become login events (302 = success)."""
        parser = WebLogParser()
        failed = parser.parse_line('10.0.0.7 - - [10/Dec/2026:10:00:00 +0000] '
                                   '"POST /login?user=admin HTTP/1.1" 401 100 "-" "phone"')
        success = parser.parse_line('10.0.0.7 - - [10/Dec/2026:10:00:05 +0000] '
                                    '"POST /login?user=admin HTTP/1.1" 302 100 "-" "phone"')
        self.assertEqual((failed.event_type, failed.user), (models.LOGIN_FAILED, "admin"))
        self.assertEqual(success.event_type, models.LOGIN_SUCCESS)

    def test_brute_force_is_detected_and_blocked(self):
        """5 wrong passwords over real HTTP -> alert -> blocked -> even the right password fails."""
        with tempfile.TemporaryDirectory() as folder:
            log = os.path.join(folder, "live.log")
            server, port = start_honeypot(log, ports=[0])      # 0 = any free port
            base = f"http://127.0.0.1:{port}"
            try:
                monitor = LiveMonitor(SIEMEngine(create_rules("no/blacklist.txt")[0]), log, WebLogParser())
                monitor.read_new_lines()
                self.assertEqual(self.send(base + "/"), 200)
                for _ in range(5):
                    self.assertEqual(self.send(base + "/login", {"username": "admin",
                                                                 "password": "secret-guess"}), 401)
                alerts = monitor.check_new_lines(monitor.read_new_lines())
                self.assertIn("Brute Force", [alert.kind for alert in alerts])
                for alert in alerts:                     # what main.py does: block the attacker
                    if alert.kind == "Brute Force":
                        block_ip(alert.ip)
                # The right password no longer works for the blocked device.
                self.assertEqual(self.send(base + "/login", {"username": "admin",
                                                             "password": "admin123"}), 403)
                self.assertEqual(self.send(base + "/"), 403)
            finally:
                server.shutdown()
                server.server_close()

            with open(log, encoding="utf-8") as file:
                text = file.read()
            self.assertNotIn("secret-guess", text)          # passwords are never saved
            self.assertNotIn("admin123", text)

    def test_right_password_works_when_not_blocked(self):
        """Without an attack, the right password logs in (the website really works)."""
        with tempfile.TemporaryDirectory() as folder:
            server, port = start_honeypot(os.path.join(folder, "live.log"), ports=[0])
            try:
                self.assertEqual(self.send(f"http://127.0.0.1:{port}/login",
                                           {"username": "admin", "password": "admin123"}), 200)
            finally:
                server.shutdown()
                server.server_close()


class TestLiveMonitor(unittest.TestCase):
    """The monitor reads only new lines and does not repeat alerts."""

    def test_reads_only_new_lines(self):
        """3 lines, then 3 more and a half-written one -> 1 alert, no repeats."""
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "live.log")
            line = ("Dec 10 03:14:{:02d} web01 sshd[1]: Failed password for root "
                    "from 1.2.3.4 port 1 ssh2\n")
            with open(path, "w", encoding="utf-8") as file:
                for second in range(3):
                    file.write(line.format(second))
            monitor = LiveMonitor(SIEMEngine([BruteForceRule()]), path, SSHLogParser(2026))
            self.assertEqual(monitor.check_new_lines(monitor.read_new_lines()), [])

            with open(path, "a", encoding="utf-8") as file:
                for second in range(3, 6):
                    file.write(line.format(second))
                file.write("Dec 10 03:15:00 web01 sshd[1]: half writ")     # no newline yet
            new_lines = monitor.read_new_lines()
            self.assertEqual(len(new_lines), 3)
            self.assertEqual(len(monitor.check_new_lines(new_lines)), 1)
            self.assertEqual(monitor.check_new_lines([]), [])


if __name__ == "__main__":
    unittest.main()
