"""Mini SIEM - the menu the user works with.   Run:  python main.py"""

import os
import webbrowser

import reports
from algorithms import benchmark_table, run_benchmark
from engine import LiveMonitor, SIEMEngine
from honeypot import block_ip, local_ip, start_honeypot
from parsers import UnknownFormatError, WebLogParser
from rules import create_rules

os.chdir(os.path.dirname(os.path.abspath(__file__)))     # so "data/..." paths always work
SAMPLE_FILES = ["data/auth.log", "data/access.log"]
OUTPUT = "output"
HONEYPOT_LOG = "data/live_access.log"


def new_engine():
    """A SIEMEngine with all the rules."""
    rules, warnings = create_rules()
    for warning in warnings:
        print("[!] " + warning)
    return SIEMEngine(rules)


def ask_number(question, smallest, biggest):
    """Ask until the user types a whole number between smallest and biggest."""
    while True:
        answer = input(question).strip()
        if answer.isdigit() and smallest <= int(answer) <= biggest:
            return int(answer)
        print(f"    Please type a number from {smallest} to {biggest}.")


def load(engine, path):
    """Load one file. Every problem becomes a message instead of a crash."""
    try:
        events, errors = engine.load_file(path)
    except (OSError, UnknownFormatError) as error:    # missing file, folder, no permission...
        print(f"[!] Cannot load {path}: {error}")
        return
    print(f"[+] {os.path.basename(path)}: {len(events)} events, {len(errors)} broken lines skipped")
    for message in errors[:3]:
        print("      skipped " + message)


# ------------------------------------------------------------- menu actions
def option_load_file(engine):
    """Menu 1: load a log file chosen by the user."""
    path = input("  Path of the log file: ").strip().strip('"')
    if path:
        load(engine, path)


def option_load_samples(engine):
    """Menu 2: load the two sample log files."""
    for path in SAMPLE_FILES:
        load(engine, path)


def option_dashboard(engine):
    """Menu 3: show the main numbers and alerts by severity."""
    engine.run_detection()
    print("\n  DASHBOARD\n" + reports.summary_text(engine.summary()))
    print("\n  Alerts by severity\n" + reports.bar_chart_text(list(engine.alerts_by_severity().items()), 30))


def option_show_alerts(engine):
    """Menu 4: run all rules and show the alerts."""
    alerts = engine.run_detection()
    print(f"\n  {len(alerts)} alert(s)\n" + reports.alerts_text(alerts))


def option_search_ip(engine):
    """Menu 5: everything about one IP address."""
    engine.run_detection()
    try:
        events, alerts = engine.search_ip(input("  IP address: "))
    except ValueError as error:
        print(f"[!] {error}")
        return
    print(f"\n  {len(events)} event(s), {len(alerts)} alert(s)\n" + reports.alerts_text(alerts))
    for event in events[:15]:
        print("    " + str(event))


def option_search_user(engine):
    """Menu 6: everything about one username."""
    try:
        events = engine.search_user(input("  Username: "))
    except ValueError as error:
        print(f"[!] {error}")
        return
    print(f"\n  {len(events)} event(s)")
    for event in events[:20]:
        print("    " + str(event))


def option_top_attackers(engine):
    """Menu 7: text bar chart of the IPs with the most failed logins."""
    print(reports.bar_chart_text(engine.top_attackers(5)))


def option_html_report(engine):
    """Save charts, CSV and the HTML report, then open the report."""
    engine.run_detection()
    try:
        charts = [reports.chart_logins_by_hour(engine, OUTPUT + "/logins_by_hour.png"),
                  reports.chart_top_attackers(engine, OUTPUT + "/top_attackers.png"),
                  reports.chart_alerts_by_severity(engine, OUTPUT + "/alerts_by_severity.png")]
        reports.save_csv(engine.alerts, OUTPUT + "/alerts.csv")
        page = reports.save_html(engine, OUTPUT + "/report.html", charts)
    except OSError as error:
        print(f"[!] Could not save the report: {error}")
        return
    print(f"[+] Saved report.html, alerts.csv and 3 charts in '{OUTPUT}'")
    webbrowser.open("file://" + os.path.abspath(page))


def option_honeypot(engine):
    """Start the fake website, let classmates attack it, catch and block them live."""
    open(HONEYPOT_LOG, "w", encoding="utf-8").close()       # start with an empty log
    try:
        server, port = start_honeypot(HONEYPOT_LOG)
    except OSError as error:
        print(f"[!] Could not start the website: {error}")
        return
    print("\n  " + "=" * 56)
    print(f"   ATTACK ME!  Open on your phone (same Wi-Fi):\n\n        http://{local_ip()}:{port}\n")
    print("  " + "=" * 56)
    print(f"  Allow the firewall if Windows asks. On this laptop: http://127.0.0.1:{port}\n")

    def stop_attacker(alert):
        """React to an alert: block anyone caught guessing passwords."""
        if alert.kind in ("Brute Force", "Account Compromise") and alert.ip:
            block_ip(alert.ip)
            print(f"  >>> BLOCKED {alert.ip}: this device cannot log in any more")

    LiveMonitor(new_engine(), HONEYPOT_LOG, WebLogParser(), show_events=True,
                on_alert=stop_attacker).run()                # runs until Ctrl+C
    server.shutdown()
    server.server_close()
    print("  Website stopped.")
    load(engine, HONEYPOT_LOG)                               # keep the attack for the report
    print("  Choose 8 to see the attack in the HTML report.")


def option_benchmark(engine):
    """Menu 10: compare the search and sort algorithms."""
    print("  Running... (a few seconds)")
    results = run_benchmark()
    print(benchmark_table(results))
    print("[+] Chart saved: " + reports.chart_benchmark(results, OUTPUT + "/benchmark.png"))


# number: (text, function, needs logs loaded first?)
MENU = {
    1: ("Load a log file", option_load_file, False),
    2: ("Load the sample logs", option_load_samples, False),
    3: ("Dashboard", option_dashboard, True),
    4: ("Show all alerts", option_show_alerts, True),
    5: ("Investigate an IP address", option_search_ip, True),
    6: ("Investigate a user", option_search_user, True),
    7: ("Top attacking IPs", option_top_attackers, True),
    8: ("HTML report + charts", option_html_report, True),
    9: ("LIVE: brute-force demo (catch and block)", option_honeypot, False),
    10: ("Algorithm benchmark", option_benchmark, False),
}


def main():
    """Show the menu again and again until the user chooses 0."""
    os.system("")                        # lets the Windows terminal show colours
    print("=" * 50 + "\n   MINI SIEM  -  Security Log Analyzer\n" + "=" * 50)
    engine = new_engine()
    while True:
        print(f"\n  ----- MENU -----  ({len(engine.events)} events loaded)")
        for number, (text, action, needs_logs) in MENU.items():
            print(f"  {number:>2}. {text}")
        print("   0. Exit")
        choice = ask_number("  Your choice: ", 0, len(MENU))
        if choice == 0:
            print("  Goodbye!")
            break
        text, action, needs_logs = MENU[choice]
        if needs_logs and not engine.events:
            print("[!] No logs loaded yet. Choose 1 or 2 first.")
        else:
            action(engine)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\n  Goodbye!")
