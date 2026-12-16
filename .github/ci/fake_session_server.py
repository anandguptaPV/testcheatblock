"""Stand-in for the Laravel session server, for the macOS CI session test.

    python3 fake_session_server.py <port> <heartbeats-before-stop> <events-file>

Serves the three agent endpoints (event, config, heartbeat). The config blocks
example.com; after N heartbeats it answers "stop". Every reported event is
appended to <events-file>, one per line.
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

PORT, STOP_AFTER, EVENTS_FILE = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
CONFIG = "[settings]\nmode = blocklist\nrefresh_seconds = 0\n\n[block_hosts]\nexample.com\n"
beats = 0


class Handler(BaseHTTPRequestHandler):
    def reply(self, body, status=200):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.endswith("/config"):
            self.reply(CONFIG)
        else:
            self.reply("not found", 404)

    def do_POST(self):
        global beats
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        if self.path.endswith("/event"):
            event = form.get("event", [""])[0]
            detail = form.get("detail", [""])[0]
            with open(EVENTS_FILE, "a") as f:
                f.write(f"{event} | os={form.get('os', [''])[0]} | {detail}\n")
            self.reply("ok")
        elif self.path.endswith("/heartbeat"):
            beats += 1
            self.reply("stop" if beats > STOP_AFTER else "continue")
        else:
            self.reply("not found", 404)

    def log_message(self, fmt, *args):
        sys.stderr.write("fake-server: " + fmt % args + "\n")


ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
