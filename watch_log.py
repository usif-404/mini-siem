"""Show the honeypot's raw web-server log live, line by line (like 'tail -f').

Run it in a second window during the live demo:
    python watch_log.py
"""

import os
import time

LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "live_access.log")
RED, GREY, RESET = "\033[91m", "\033[90m", "\033[0m"


def short(line):
    """Cut the long browser name off the end so each request fits on one line."""
    parts = line.split('"')
    if len(parts) >= 3:
        return '"'.join(parts[:3]).rstrip()     # ip, time, request and status code
    return line


def colour(line):
    """Grey for normal lines, red for failed (401) and blocked (403) attempts."""
    if '" 401 ' in line or '" 403 ' in line:
        return RED + line + RESET
    return GREY + line + RESET


def follow(path):
    """Print new lines of the file forever. Starts again if the file is emptied."""
    position = 0
    while True:
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0                         # the demo has not started yet
        if size < position:
            position = 0                     # a new demo emptied the file
        if size > position:
            with open(path, "rb") as file:       # bytes, so positions are exact on Windows
                file.seek(position)
                data = file.read()
            data = data[:data.rfind(b"\n") + 1]  # keep a half-written line for next time
            position += len(data)
            for line in data.decode("utf-8", errors="replace").splitlines():
                print(colour(short(line)), flush=True)
        time.sleep(0.5)


if __name__ == "__main__":
    if os.name == "nt":
        os.system("")                        # colours in the Windows console
    print("LIVE WEB-SERVER LOG  (data/live_access.log)  -  Ctrl+C to stop\n")
    try:
        follow(LOG_FILE)
    except KeyboardInterrupt:
        print("\nStopped.")
