# Mini SIEM: Security Log Analyzer

> A Python program that reads security logs from Linux servers and web servers, finds attacks (password guessing, stolen accounts, SQL injection, hacking tools...) and shows the most dangerous ones first, as a coloured table in the terminal and as an HTML dashboard.

**Course:** Advanced Computer Programming (EED 261 / EED 361), Future University in Egypt, Fall 2026
**Team:** Yousef Waleed (20222220) · Ramez Mohamed (20222468) · Amgad Mohamed (20203616)

![Login activity](docs/images/logins_by_hour.png)

---

## Contents
1. [What it does](#1-what-it-does)
2. [Quick start (under 5 minutes)](#2-quick-start-under-5-minutes)
3. [The menu](#3-the-menu)
4. [Live demo: catch an attack while it happens](#4-live-demo-catch-an-attack-while-it-happens)
5. [Sample data and the attacks hidden in it](#5-sample-data-and-the-attacks-hidden-in-it)
6. [Detection rules](#6-detection-rules)
7. [Design](#7-design)
8. [Course topics used](#8-course-topics-used)
9. [Testing](#9-testing)
10. [Algorithm efficiency](#10-algorithm-efficiency)
11. [Error handling](#11-error-handling)
12. [Extensions (bonus)](#12-extensions-bonus)
13. [Limitations and future work](#13-limitations-and-future-work)

---

## 1. What it does

Companies use a **SIEM** (Security Information and Event Management) system to watch the logs of all their machines and raise an alert when something looks like an attack. Mini SIEM is a small version of that idea, built only with what we learned in the course.

```
                                                     ┌─> coloured table in the terminal
  access.log ─> parser ─> LogEvent ─> rules ─> Alert ─┼─> HTML dashboard + CSV file
                                                     └─> charts (matplotlib)
```

* Reads **web server access logs** (Apache / Nginx format): page visits **and** website login attempts. It checks the format by itself and refuses files it does not understand.
* **5 detection rules**, with severity levels (MEDIUM, HIGH, CRITICAL). The most dangerous alerts are listed first.
* **Investigate** one IP address or one user and see everything they did.
* **HTML dashboard**, CSV file and charts.
* **Live brute-force demo**: the program runs a fake login website (a *honeypot*) on your laptop. Classmates try to guess the password from their phones; Mini SIEM raises an alert and **blocks** them while they are doing it.

---

## 2. Quick start (under 5 minutes)

You need **Python 3.8 or newer**.

```bash
# 1. Go into the project folder
cd mini-siem

# 2. Install the library we use (matplotlib for charts)
pip install -r requirements.txt

# 3. Start the program
python main.py
```

In the menu type **`2`** (load the sample logs), then **`4`** (show alerts), then **`8`** (open the HTML report).

To run the tests:
```bash
python -m unittest discover -s tests -v
```

> On Windows, if `python` is not found, use `py` instead.

---

## 3. The menu

```
  ----- MENU -----  (546 events loaded)
   1. Load a log file
   2. Load the sample log
   3. Dashboard
   4. Show all alerts
   5. Investigate an IP address
   6. Investigate a user
   7. Top attacking IPs
   8. HTML report + charts
   9. LIVE: brute-force demo (catch and block)
  10. Algorithm benchmark
   0. Exit
```

Example of option 4:
```
  SEVERITY TIME                RULE                 IP               DETAILS
  CRITICAL 2026-12-10 03:14:05 Brute Force          185.220.101.47   60 failed logins in a short time (users: root)
  CRITICAL 2026-12-10 13:47:45 Account Compromise   103.75.190.12    login as 'dave' succeeded after 8 failures
  HIGH     2026-12-10 01:30:06 Web Attack           203.0.113.66     SQL Injection: 4 request(s), e.g. /products?id=4' OR '1'='1
  HIGH     2026-12-10 16:05:40 Threat Intel Match   89.248.165.20    IP is on the blacklist (1 events)
  MEDIUM   2026-12-10 05:02:53 User Enumeration     45.155.205.233   tried 12 usernames (admin, deploy, ftpuser, ...)
```

Option 8 saves `output/report.html`, `output/alerts.csv` and 3 charts, then opens the report in your browser:

![HTML report](docs/images/html_report.png)

---

## 4. Live demo: catch an attack while it happens

Nothing is simulated here: **real people try to brute-force a real login page**, and Mini SIEM **catches and blocks them**.

1. Run `python main.py` and choose **9**. The program starts a fake **"Python Course · Demo Login"** website (a **honeypot**, `honeypot.py`) and prints its address, for example `http://192.168.1.11:8080`.
2. Classmates on the **same Wi-Fi** open that address on their phones. It looks like a normal login page with no hints. The presenter asks them to guess the admin password as fast as they can.
3. Every login attempt is written to a real web-server log (`data/live_access.log`). Mini SIEM reads it every second and prints each attempt. To show the raw log too, run `python watch_log.py` in a second window.
4. After about 5 wrong passwords from one phone, the **Brute Force** alert appears and that phone is **blocked**. From then on it only sees *"Access blocked"*, **even if it types the right password** (`admin123`).
5. Press `Ctrl+C` to stop. The attack is kept, so option **8** shows it in the HTML report.

<p><img src="docs/images/honeypot_phone.png" width="300"> <img src="docs/images/live_terminal.png" width="520"></p>

**Notes**
* The first time, Windows Firewall may ask about Python: click **Allow** (private networks).
* Some university Wi-Fi networks block phone-to-laptop traffic. If the phones cannot open the page, turn on a **phone hotspot**, connect the laptop and 2–3 classmates to it, and run option 9 again.
* You can also attack it yourself from the laptop's browser at `http://127.0.0.1:8080`.
* **Passwords are never saved.** Only the username and whether the login worked go into the log.

---

## 5. Sample data and the attacks hidden in it

The file `data/access.log` covers one day (10 Dec 2026) of normal staff activity and normal website visitors, with 7 attacks mixed in. A few broken lines are included on purpose to show that the program skips them without crashing.

| # | File | Attacker IP | What happens | Alert we expect |
|---|---|---|---|---|
| 1 | access.log (logins) | 185.220.101.47 | 60 password guesses on `root` in 4 minutes | Brute Force (CRITICAL) |
| 2 | access.log (logins) | 45.155.205.233 | tries 12 usernames (admin, test, oracle...) | User Enumeration |
| 3 | access.log (logins) | 103.75.190.12 | 8 failures on `dave`, then **success** | Account Compromise (CRITICAL) |
| 4 | access.log (logins) | 89.248.165.20 | only one quiet attempt | Threat Intel Match (blacklist) |
| 5 | access.log | 203.0.113.66 | `sqlmap` SQL injection | Web Attack |
| 6 | access.log | 198.51.100.23 | `<script>` XSS attempts | Web Attack |
| 7 | access.log | 192.0.2.77 | `gobuster` guesses 25 pages, then `../../etc/passwd` | Web Attack |

A test (`test_all_hidden_attacks_found`) checks that all 7 attacks are found, and another one checks that normal staff and visitors get no false alarms.

---

## 6. Detection rules

All the numbers can be changed at the top of `rules.py`.

| Rule | Severity | When it fires | How |
|---|---|---|---|
| Brute Force | HIGH (CRITICAL if 4× the limit) | ≥ 5 failed logins from one IP within 5 minutes | sliding window, O(n) |
| Account Compromise | CRITICAL | a successful login after ≥ 5 failures from the same IP | loop over each IP's events in time order |
| User Enumeration | MEDIUM | one IP tries ≥ 5 different usernames | a `set` of usernames |
| Web Attack | HIGH | SQL injection, XSS, `../`, or a hacking tool name | dictionary of attack patterns |
| Threat Intel Match | HIGH | the IP is in `data/blacklist.txt` (500 IPs) | **recursive binary search** |

The three login rules read the website login lines (`POST /login?user=...`): status `302` means the login worked, anything else means it failed. The live honeypot writes exactly the same lines.

---

## 7. Design

The program has **8 files**, and each one has a single job:

| File | Job | Main parts |
|---|---|---|
| `models.py` | the data | `LogEvent`, `Alert`, `ip_to_int()` |
| `parsers.py` | read log files | `LogParser` → `WebLogParser`, `choose_parser()` |
| `rules.py` | find attacks | `DetectionRule` → 5 rule classes, `max_in_window()` |
| `algorithms.py` | sorting and searching | `merge_sort()`, `binary_search()`, `run_benchmark()` |
| `engine.py` | connect everything | `SIEMEngine`, `LiveMonitor` |
| `reports.py` | show results | terminal tables, `save_csv()`, `save_html()`, charts |
| `honeypot.py` | the fake website for the live demo | `HoneypotHandler`, `start_honeypot()` |
| `main.py` | the menu | one small function for every menu option |

Plus `tests/test_siem.py` and `watch_log.py` (shows the raw honeypot log in a second window).

### Classes and inheritance
```
LogParser                      (opens the file, skips broken lines)
 └── WebLogParser              writes its own parse_line(); a new log format = a new class

DetectionRule                  (every rule writes its own check())
 ├── BruteForceRule
 ├── AccountCompromiseRule
 ├── UserEnumerationRule
 ├── WebAttackRule
 └── BlacklistRule
```
`SIEMEngine.run_detection()` just calls `rule.check(events)` on every rule. It does not need to know which rule it is (**polymorphism**). Adding a new rule means writing one new class.

### Why these data structures?
* **One `LogEvent` class for every event.** Rules never read raw text, so a new log format only needs a new parser class.
* **Dictionary `{ip: [events]}`** groups all events of each attacker in one pass.
* **Set** counts the *different* usernames an IP tried.
* **Sorted list + binary search** for the blacklist: it is checked for every IP, so O(log n) matters.

---

## 8. Course topics used

| Course topic | Where in the code |
|---|---|
| Branching (`if/elif/else`) | `WebLogParser.parse_line()` decides the event type; `HoneypotHandler.do_GET()` picks the page |
| Strings | `split()`, `startswith()`, `strip()`, `replace()` in every parser; `decode_url()` |
| Loops | every parser and rule; the `while` loop in `max_in_window()` |
| Bisection / guess-and-check | `binary_search()` |
| Functions, docstrings, functions as arguments | every function has a docstring; `key=lambda ...` passed to `merge_sort()` |
| Lists, tuples, list comprehensions | event lists, `(ip, attack)` tuple keys, `[e for e in events if e.ip == ip]` |
| Dictionaries | `group_by_ip()`, `SIGNATURES`, `MENU` |
| Exceptions | `LogParseError`, `UnknownFormatError`, `try/except` around every file and input |
| Recursion | `merge_sort()`, `binary_search()` |
| Classes and inheritance | the parser and rule families, `HoneypotHandler`, `SIEMEngine`, `LiveMonitor` |
| Files | reading logs and the blacklist; writing CSV and HTML |
| matplotlib | 4 charts in `reports.py` |
| Testing / complexity | `tests/test_siem.py`, `run_benchmark()` |

---

## 9. Testing

```bash
python -m unittest discover -s tests -v
```
**40 tests, all passing.** They check:

* **Algorithms:** merge sort gives the same result as `sorted()` on random lists; binary search on found, missing and **empty** lists; binary search on 1024 items needs at most 11 steps.
* **Parsers:** every kind of line; **broken lines** raise `LogParseError` but never stop the file.
* **Invalid input:** IPs like `10.0.0.256`, `abc`, `""`, `12345`; rule settings `0`, `-3`, `"5"`, `2.5`, `True`; **missing**, **empty** and **unknown** files.
* **Rules:** each rule fires at its limit and stays quiet just below it.
* **Whole program:** all 7 hidden attacks are found and there are no false alarms.
* **Live monitor:** it reads only new lines, waits for a half-written line, and never repeats an alert.
* **Honeypot:** the test starts the real website, sends 5 wrong passwords over real HTTP, checks that **Brute Force** is detected, blocks the attacker, and checks that **even the right password is then refused** (403). It also checks that **no password is ever written to the log**.

---

## 10. Algorithm efficiency

Menu option **10** measures our own algorithms on random lists:

```
      n | linear search | binary search | selection sort | merge sort | sorted()
    500 |     479.7 st. |       8.9 st. |       0.0067 s |   0.0006 s | 0.00003 s
   1000 |     968.3 st. |       9.9 st. |       0.0271 s |   0.0013 s | 0.00007 s
   2000 |    1912.7 st. |      10.9 st. |       0.1095 s |   0.0030 s | 0.00015 s
```
![Benchmark](docs/images/benchmark.png)

* **Searching:** linear search needs about n comparisons. Binary search needs only about 11 for 2000 items (log₂ 2000 ≈ 11). This is why the blacklist is kept sorted.
* **Sorting:** doubling n makes selection sort about 4× slower (O(n²)). At n = 2000 it is about 35× slower than merge sort (O(n log n)). Python's `sorted()` has the same complexity as merge sort but is about 20× faster, because it is written in C.
* **Brute force rule:** the simple way (for every failure, count the next 5 minutes) is O(n²). Our sliding window looks at each event at most twice, so it is O(n).

The exact times change a little from computer to computer.

---

## 11. Error handling

| Situation | What the program does |
|---|---|
| File does not exist / is a folder / no permission | `[!] File not found: missing.log`, and the menu continues |
| Empty file or unknown format | `[!] cannot recognise the format of notes.txt` |
| Broken lines inside a log | skipped and counted (`skipped line 92: bad date`) |
| Bad IP when searching | `[!] 'abc' is not a valid IP address` |
| Letters or a wrong number in the menu | asks again |
| Blacklist file missing | a warning; the other 4 rules still work |
| Website port already in use | tries ports 8080, 8081, 8082, 8000; if all are busy, shows a message |
| `Ctrl+C` | `Goodbye!` instead of an error |

---

## 12. Extensions (bonus)

* **Live honeypot with automatic blocking**: classmates brute-force a real login page from their phones; the attacker is detected and blocked in real time
* **HTML dashboard** report
* **Threat-intelligence blacklist** checked with recursive binary search
* **Algorithm benchmark** comparing our code with Python's `sorted()`

---

## 13. Limitations and future work

* Only IPv4 addresses (no IPv6).
* Only one log format (web access logs). Future work: add parsers for SSH, firewall and DNS logs.
* Rules only find attacks we described. Future work: learn what is normal for each user and flag anything unusual.
* All events are kept in memory, so very big logs (millions of lines) would be slow.
* Ideas: show the attacker's country (GeoIP), send an e-mail for CRITICAL alerts.

---

*For learning only. Only analyse logs of systems you own or are allowed to monitor.*
