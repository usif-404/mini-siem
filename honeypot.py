"""Honeypot: a fake "Python Course" login website running on this laptop.

Classmates open it from their phones (same Wi-Fi) and try to guess the admin
password (brute force). Every request goes into a real web-server log
(data/live_access.log). The LiveMonitor reads it, raises an alert and BLOCKS
the attacker. Passwords are NEVER saved, only the username and the result.
"""

import socket
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

LOG_FILE = "data/live_access.log"
DEMO_USER, DEMO_PASSWORD = "admin", "admin123"      # weak on purpose
PORTS_TO_TRY = [8080, 8081, 8082, 8000]

STYLE = """<style>
body {font-family: Segoe UI, Arial, sans-serif; padding: 24px 16px; color: #f5f3f4; background: #0a090c}
.box {max-width: 420px; margin: 24px auto; background: #151318; border-radius: 16px; padding: 32px 28px}
.kicker {color: #e11d2e; font-size: 12px; font-weight: 700; letter-spacing: 2px}
input, button {width: 100%; padding: 12px; margin: 6px 0 16px; border-radius: 8px; border: 1px solid #33292f;
               background: #0d0c0f; color: #f5f3f4; box-sizing: border-box}
button {background: #e11d2e; font-weight: 700; border: 0}
.error {background: #3a0d14; color: #ff8a94; padding: 10px; border-radius: 8px}
.ok {color: #4ade80}  .note {color: #6f666b; font-size: 12px; text-align: center}  a {color: #ff5a66}
</style>"""
NOTE = '<p class="note">Demo for a university project - please do not use a real password</p>'


def page(title, body):
    """A full HTML page with the shared style."""
    return (f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{title}</title>"
            f"<meta name='viewport' content='width=device-width, initial-scale=1'>{STYLE}</head>"
            f"<body><div class='box'>{body}{NOTE}</div></body></html>")


def login_page(error=""):
    """The main page: the demo login form, with an optional error message."""
    message = f'<div class="error">{error}</div>' if error else ""
    return page("Python Course - Demo Login", f"""<p class="kicker">DEMO LOGIN</p>
<h1>Python Course</h1>{message}
<form method="post" action="/login">
<label>Username</label><input name="username" autocomplete="off">
<label>Password</label><input name="password" type="password">
<button>Sign in</button></form>""")


NOT_FOUND_PAGE = page("Not found", '<h2>404 - page not found</h2><p><a href="/">Back</a></p>')
WELCOME_PAGE = page("Welcome", '<p class="kicker">SIGNED IN</p><h1 class="ok">Welcome back, admin</h1>')
BLOCKED_PAGE = page("Access blocked", '<p class="kicker">ACCESS BLOCKED</p><h1>Too many failed attempts</h1>'
                    '<div class="error">Our security system detected a brute-force attack '
                    'from this device and blocked it.</div>')


def clean_for_log(text):
    """Make text safe for one log line (no quotes, spaces or new lines)."""
    return text.replace('"', "%22").replace(" ", "%20").replace("\n", "").replace("\r", "")


class HoneypotHandler(BaseHTTPRequestHandler):
    """Answers every request of the fake website and writes it to the log."""

    log_path = LOG_FILE
    log_lock = threading.Lock()     # several phones may send requests at the same time
    blocked_ips = set()             # attackers blocked by the SIEM

    def do_GET(self):
        """Answer GET requests (opening a page)."""
        if self.refuse_if_blocked("GET"):
            return
        if urlparse(self.path).path in ("/", "/login"):
            self.reply(200, login_page())
        else:
            self.reply(404, NOT_FOUND_PAGE)
        self.write_log("GET", self.path)

    def do_POST(self):
        """The login form. The password is checked but never saved."""
        if self.refuse_if_blocked("POST"):
            return
        if urlparse(self.path).path != "/login":
            self.reply(404, NOT_FOUND_PAGE)
            self.write_log("POST", self.path)
            return
        length = min(int(self.headers.get("Content-Length") or 0), 2000)
        form = parse_qs(self.rfile.read(length).decode("utf-8", errors="replace"))
        username = form.get("username", [""])[0][:40]
        password = form.get("password", [""])[0]
        if username == DEMO_USER and password == DEMO_PASSWORD:
            self.reply(302, WELCOME_PAGE)
        else:
            self.reply(401, login_page("Wrong username or password."))
        self.write_log("POST", "/login?user=" + quote(username, safe=""))   # never the password

    def refuse_if_blocked(self, method):
        """A blocked device only gets the 'blocked' page."""
        if self.client_address[0] not in HoneypotHandler.blocked_ips:
            return False
        self.reply(403, BLOCKED_PAGE)
        self.write_log(method, "/blocked")
        return True

    def reply(self, status, body):
        """Send an HTML answer. 302 is only written in the log as "logged in"."""
        data = body.encode("utf-8")
        self.last_status, self.last_size = status, len(data)
        self.send_response(200 if status == 302 else status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def write_log(self, method, url):
        """Add one line in the Apache 'combined' format to the log file."""
        agent = clean_for_log(self.headers.get("User-Agent", "-"))[:150]
        line = (f'{self.client_address[0]} - - [{datetime.now():%d/%b/%Y:%H:%M:%S} +0000] '
                f'"{method} {clean_for_log(url)} HTTP/1.1" {self.last_status} {self.last_size} "-" "{agent}"\n')
        with self.log_lock, open(self.log_path, "a", encoding="utf-8") as file:
            file.write(line)

    def log_message(self, format, *args):
        """Silence the default printing of every request."""


def block_ip(ip):
    """From now on the website refuses all requests of this device."""
    with HoneypotHandler.log_lock:
        HoneypotHandler.blocked_ips.add(ip)


def local_ip():
    """This laptop's IP on the Wi-Fi (a UDP connect sends no data, it only picks the card)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def start_honeypot(log_path=LOG_FILE, ports=PORTS_TO_TRY):
    """Start the website in the background on the first free port -> (server, port)."""
    HoneypotHandler.log_path = log_path
    HoneypotHandler.blocked_ips = set()             # a new demo: nobody is blocked
    for port in ports:
        try:
            server = ThreadingHTTPServer(("0.0.0.0", port), HoneypotHandler)
        except OSError:
            continue                                # port busy: try the next one
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server, server.server_address[1]
    raise OSError("all ports are busy: " + ", ".join(map(str, ports)))
