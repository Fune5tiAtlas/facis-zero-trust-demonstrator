#!/usr/bin/env python3
"""In-memory probes of writer.http, the writer's one HTTP call (README, "One writer"):

  1. a server that answers drop by drop (one byte every 0.25 s, 40 bytes) is abandoned at the call's
     timeout, the whole answer included, not after a socket timeout per drop;
  2. a write whose deadline has passed is not sent at all (the server sees no request).

  python3 scripts/train-writer/http_probe_test.py
"""
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import writer  # noqa: E402

seen = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):   # the slow drip
        self.send_response(200)
        self.send_header("Content-Length", "40")
        self.end_headers()
        try:
            for _ in range(40):
                self.wfile.write(b"x")
                self.wfile.flush()
                time.sleep(0.25)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_PUT(self):
        seen.append(self.path)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{server.server_address[1]}"
failures = 0


def check(ok, what):
    global failures
    print(("PASS  " if ok else "FAIL  ") + what)
    failures += 0 if ok else 1


start = time.monotonic()
try:
    writer.http("GET", f"{base}/drip", raw=True, retry=False, timeout=2)
    outcome = "answered"
except TimeoutError:
    outcome = "timeout"
except Exception as e:   # noqa: BLE001
    outcome = f"{type(e).__name__}: {e}"
took = time.monotonic() - start
check(outcome == "timeout" and took < 3, f"a 10 s drip abandoned at the 2 s timeout ({outcome} after {took:.1f} s)")

try:
    writer.http("PUT", f"{base}/write", {}, retry=False, timeout=2, deadline=time.monotonic() - 1)
    outcome = "sent"
except writer.NotLeader:
    outcome = "refused"
except Exception as e:   # noqa: BLE001
    outcome = f"{type(e).__name__}: {e}"
check(outcome == "refused" and not seen, f"a write past its deadline not sent ({outcome}; the server saw {len(seen)} request(s))")

writer.http("PUT", f"{base}/write", {}, retry=False, timeout=2, deadline=time.monotonic() + 5)
check(seen == ["/write"], "a write before its deadline is sent")

print("http_probe_test: " + ("all checks passed" if not failures else f"{failures} check(s) failed"))
sys.exit(1 if failures else 0)
