"""Everything the user sees: terminal tables, CSV file, HTML report and charts."""

import csv
import html
import os

import matplotlib
matplotlib.use("Agg")                # save charts to files, never open a window
import matplotlib.pyplot as plt      # noqa: E402

import models                        # noqa: E402

TERMINAL_COLOURS = {"LOW": "\033[36m", "MEDIUM": "\033[33m", "HIGH": "\033[31m", "CRITICAL": "\033[1;41m"}
RESET = "\033[0m"
WEB_COLOURS = {"LOW": "#2b7bb9", "MEDIUM": "#d69e00", "HIGH": "#d0453b", "CRITICAL": "#7a0019"}


# ------------------------------------------------------------- terminal text
def summary_text(summary):
    """Return the summary dictionary as aligned lines of text."""
    return "\n".join(f"  {label:<24}: {value}" for label, value in summary.items())


def alerts_text(alerts, colour=True):
    """The alerts as a table, one per line."""
    if not alerts:
        return "  No alerts."
    lines = [f"  {'SEVERITY':<8} {'TIME':<19} {'RULE':<20} {'IP':<16} DETAILS", "  " + "-" * 100]
    for alert in alerts:
        severity = f"{alert.severity:<8}"
        if colour:
            severity = TERMINAL_COLOURS[alert.severity] + severity + RESET
        lines.append(f"  {severity} {alert.timestamp:%Y-%m-%d %H:%M:%S} {alert.rule_name:<20} "
                     f"{str(alert.ip or '-'):<16} {alert.description}")
    return "\n".join(lines)


def bar_chart_text(pairs, width=40):
    """A bar chart made of # from a list of (label, number)."""
    if not pairs:
        return "  (no data)"
    biggest = max(number for label, number in pairs) or 1
    return "\n".join(f"  {str(label):<16} | {'#' * round(number / biggest * width)} {number}"
                     for label, number in pairs)


# ------------------------------------------------------------------- files
def save_csv(alerts, path):
    """Save the alerts as CSV (opens in Excel)."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["time", "severity", "rule", "ip", "description"])
        for alert in alerts:
            writer.writerow([f"{alert.timestamp:%Y-%m-%d %H:%M:%S}", alert.severity,
                             alert.rule_name, alert.ip or "", alert.description])
    return path


def save_html(engine, path, chart_files):
    """Save a dashboard web page with the alerts, top attackers and charts."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    counts = engine.alerts_by_severity()
    summary = engine.summary()
    cards = "".join(f'<div class="card" style="border-color:{WEB_COLOURS[level]}">'
                    f'<b style="color:{WEB_COLOURS[level]}">{counts[level]}</b>{level}</div>'
                    for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW"])
    # html.escape stops attack text such as <script> from running in the page
    alert_rows = "".join(f'<tr><td><span class="sev" style="background:{WEB_COLOURS[a.severity]}">'
                         f'{a.severity}</span></td><td>{a.timestamp:%Y-%m-%d %H:%M:%S}</td>'
                         f'<td>{a.rule_name}</td><td>{html.escape(str(a.ip or "-"))}</td>'
                         f'<td>{html.escape(a.description)}</td></tr>' for a in engine.alerts)
    attacker_rows = "".join(f"<tr><td>{ip}</td><td>{n}</td></tr>" for ip, n in engine.top_attackers(10))
    images = "".join(f'<img src="{os.path.basename(name)}">' for name in chart_files)
    summary_rows = "".join(f"<tr><th>{label}</th><td>{value}</td></tr>" for label, value in summary.items())

    page = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Mini SIEM Report</title>
<style>
body {{font-family: Segoe UI, Arial, sans-serif; margin: 32px; color: #222; background: #f6f7f9}}
.cards {{display: flex; gap: 12px}}
.card {{background: #fff; border-left: 6px solid; padding: 12px 20px; min-width: 110px}}
.card b {{display: block; font-size: 28px}}
table {{border-collapse: collapse; background: #fff; width: 100%}}
th, td {{text-align: left; padding: 6px 10px; border-bottom: 1px solid #e3e3e3; font-size: 14px}}
.sev {{color: #fff; padding: 2px 8px; border-radius: 4px; font-size: 12px}}
img {{max-width: 48%; margin: 8px 1% 0 0; background: #fff}}
</style></head><body>
<h1>Mini SIEM - Security Report</h1>
<p>{summary["Events"]} events from {summary["Log files loaded"]} log file(s).</p>
<div class="cards">{cards}</div>
<h2>Alerts</h2>
<table><tr><th>Severity</th><th>Time</th><th>Rule</th><th>IP</th><th>Details</th></tr>{alert_rows}</table>
<h2>Top attacking IPs</h2>
<table><tr><th>IP</th><th>Failed logins</th></tr>{attacker_rows}</table>
<h2>Charts</h2>{images}
<h2>Summary</h2><table>{summary_rows}</table>
</body></html>"""
    with open(path, "w", encoding="utf-8") as file:
        file.write(page)
    return path


# ------------------------------------------------------------------ charts
def save_chart(figure, path):
    """Save a matplotlib figure as PNG and close it."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    figure.tight_layout()
    figure.savefig(path, dpi=120)
    plt.close(figure)
    return path


def chart_logins_by_hour(engine, path):
    """Failed and successful logins in each hour of the day."""
    hours = list(range(24))
    success = engine.events_per_hour(models.LOGIN_SUCCESS)
    figure, axes = plt.subplots(figsize=(9, 4))
    axes.bar(hours, success, color="#3c9d5d", label="Successful logins")
    axes.bar(hours, engine.events_per_hour(models.LOGIN_FAILED), bottom=success,
             color="#d0453b", label="Failed logins")
    axes.set(xticks=hours, xlabel="Hour of day", ylabel="Number of events", title="Login activity by hour")
    axes.legend()
    return save_chart(figure, path)


def chart_top_attackers(engine, path):
    """The IPs with the most failed logins (biggest on top)."""
    pairs = engine.top_attackers(8)[::-1]
    figure, axes = plt.subplots(figsize=(8, 4))
    axes.barh([ip for ip, n in pairs], [n for ip, n in pairs], color="#d0453b")
    axes.set(xlabel="Failed login attempts", title="Top attacking IP addresses")
    return save_chart(figure, path)


def chart_alerts_by_severity(engine, path):
    """The number of alerts of each severity."""
    counts = engine.alerts_by_severity()
    figure, axes = plt.subplots(figsize=(6, 4))
    axes.bar(list(counts), list(counts.values()), color=[WEB_COLOURS[level] for level in counts])
    axes.set(ylabel="Alerts", title="Alerts by severity")
    return save_chart(figure, path)


def chart_benchmark(results, path):
    """Search comparisons and sorting time against list size."""
    figure, (left, right) = plt.subplots(1, 2, figsize=(11, 4))
    sizes = results["sizes"]
    left.plot(sizes, results["linear_steps"], "o-", label="Linear search  O(n)")
    left.plot(sizes, results["binary_steps"], "s-", label="Binary search  O(log n)")
    left.set(xlabel="List size (n)", ylabel="Average comparisons", title="Searching")
    right.plot(sizes, results["selection_time"], "o-", label="Selection sort  O(n^2)")
    right.plot(sizes, results["merge_time"], "s-", label="Merge sort  O(n log n)")
    right.plot(sizes, results["builtin_time"], "^-", label="Python sorted()")
    right.set(yscale="log", xlabel="List size (n)", ylabel="Seconds (log scale)", title="Sorting")
    left.legend()
    right.legend()
    return save_chart(figure, path)
