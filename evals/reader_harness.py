#!/usr/bin/env python3
"""Black-box scenarios of the trust-list reader (connector admit-peers), run against stand-ins in a temp dir.

usage: reader_harness.py <scenario>   (CONNECTOR_BIN and EVAL_TMP in the environment)
Scenarios: tls12, https-only, proxy-down, channel-down, no-list-yet.
Exit 0 pass, 1 fail, 77 cannot be run. Standard library and curl/openssl only."""
import json, os, shutil, socket, ssl, subprocess, sys, tempfile, threading, time

BIN = os.environ.get("CONNECTOR_BIN")
TMP = os.environ.get("EVAL_TMP") or tempfile.mkdtemp()
if not BIN or not os.access(BIN, os.X_OK):
    print("UNVERIFIABLE: the connector binary could not be built (no Go and no Docker)"); sys.exit(77)
for t in ("openssl", "curl"):
    if not shutil.which(t):
        print("UNVERIFIABLE: %s is not installed" % t); sys.exit(77)

def die(m): print("FAIL: " + m); sys.exit(1)
def ok(m): print("ok: " + m)

def mkcert():
    c, k = TMP + "/srv.crt", TMP + "/srv.key"
    r = subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                        "-keyout", k, "-out", c, "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"], capture_output=True)
    if r.returncode: print("UNVERIFIABLE: cannot make a throwaway certificate"); sys.exit(77)
    return c, k

class Origin:
    """A TLS server standing in for the public entry; counts TCP accepts, completed handshakes, HTTP requests."""
    def __init__(self, cert, key, maxv=None, stall=False):
        self.accepts = self.handshakes = self.requests = 0; self.versions = []; self.stall = stall
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key)
        if maxv: ctx.maximum_version = maxv
        self.ctx = ctx
        self.s = socket.socket(); self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(("127.0.0.1", 0)); self.s.listen(32); self.port = self.s.getsockname()[1]
        threading.Thread(target=self.loop, daemon=True).start()
    def loop(self):
        while True:
            try: c, _ = self.s.accept()
            except OSError: return
            self.accepts += 1
            threading.Thread(target=self.one, args=(c,), daemon=True).start()
    def one(self, c):
        try:
            if self.stall: time.sleep(60); return
            c.settimeout(5); t = self.ctx.wrap_socket(c, server_side=True)
            self.handshakes += 1; self.versions.append(t.version())
            data = t.recv(4096)
            if data:
                self.requests += 1
                t.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            t.close()
        except Exception: pass
    def close(self): self.s.close()

class Proxy:
    """An HTTP CONNECT proxy; counts CONNECTs and their authorities, relays to the origin; mode 'ok' or 'unavailable' (503)."""
    def __init__(self, origin_port, mode="ok"):
        self.connects = []; self.origin_port = origin_port; self.mode = mode
        self.s = socket.socket(); self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(("127.0.0.1", 0)); self.s.listen(32); self.port = self.s.getsockname()[1]
        threading.Thread(target=self.loop, daemon=True).start()
    def loop(self):
        while True:
            try: c, _ = self.s.accept()
            except OSError: return
            threading.Thread(target=self.one, args=(c,), daemon=True).start()
    def one(self, c):
        try:
            buf = b""
            while b"\r\n\r\n" not in buf: buf += c.recv(4096)
            line = buf.split(b"\r\n")[0].decode()
            self.connects.append(line)
            if not line.startswith("CONNECT ") or self.mode != "ok":
                c.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"); c.close(); return
            u = socket.create_connection(("127.0.0.1", self.origin_port))
            c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            def pump(a, b):
                try:
                    while True:
                        d = a.recv(65536)
                        if not d: break
                        b.sendall(d)
                except Exception: pass
                finally:
                    try: b.shutdown(socket.SHUT_WR)
                    except Exception: pass
            threading.Thread(target=pump, args=(u, c), daemon=True).start(); pump(c, u)
        except Exception: pass
    def close(self): self.s.close()

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

class Reader:
    def __init__(self, url, extra=(), env=None, name="reader", refresh="3s"):
        self.port = free_port(); self.errf = open(TMP + "/%s.err" % name, "w+")
        e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}; e.update(env or {})
        self.p = subprocess.Popen([BIN, "admit-peers", "--addr", "127.0.0.1:%d" % self.port, "--tspa-url", url,
            "--trust-framework", "fw.example", "--trust-list-issuer", "did:web:localhost%3A1", "--zone", "a", "--refresh", refresh, *extra],
            stdout=subprocess.DEVNULL, stderr=self.errf, env=e)
    def log(self):
        self.errf.flush(); self.errf.seek(0); out = []
        for l in self.errf.read().splitlines():
            try: out.append(json.loads(l))
            except Exception: out.append({"raw": l})
        return out
    def wait_log(self, pred, timeout=20):
        end = time.time() + timeout
        while time.time() < end:
            for r in self.log():
                if pred(r): return r
            if self.p.poll() is not None: break
            time.sleep(0.2)
        return None
    def check(self):
        """One ext_authz Check over gRPC (an empty request); returns (seconds, body bytes)."""
        z = TMP + "/z5"; open(z, "wb").write(b"\0\0\0\0\0")
        t0 = time.time()
        r = subprocess.run(["curl", "-s", "--max-time", "10", "--http2-prior-knowledge", "-H", "content-type: application/grpc", "-H", "te: trailers",
            "--data-binary", "@" + z, "http://127.0.0.1:%d/envoy.service.auth.v3.Authorization/Check" % self.port], capture_output=True)
        return time.time() - t0, r.stdout
    def wait_up(self):
        end = time.time() + 15
        while time.time() < end:
            try: socket.create_connection(("127.0.0.1", self.port), 0.5).close(); return True
            except OSError: time.sleep(0.2)
            if self.p.poll() is not None: return False
        return False
    def stop(self):
        if self.p.poll() is None: self.p.terminate()
        try: self.p.wait(5)
        except Exception: self.p.kill()

def expect_503(rd, what):
    dt, body = rd.check()
    if b"CHAN-TRUST-UNREACHABLE" not in body or b"\xf7\x03" not in body:
        die("%s: the request was not refused with 503 CHAN-TRUST-UNREACHABLE: %r" % (what, body[:160]))
    ok("%s: every request is refused with 503 CHAN-TRUST-UNREACHABLE (answered in %.2f s)" % (what, dt)); return dt

def failure_record(rd, what):
    r = rd.wait_log(lambda r: r.get("msg") == "trust-list refresh" and r.get("outcome") == "failed")
    if not r: die("%s: no failed-refresh record: %s" % (what, rd.log()[-3:]))
    f = rd.wait_log(lambda r: r.get("msg") == "trust-list fetch" and r.get("outcome") in ("failed", "refused"), 5)
    cause = (f or {}).get("cause") or r.get("cause")
    if not cause: die("%s: the failure was recorded without its cause: %s" % (what, r))
    ok("%s: failure recorded with its cause: %s" % (what, cause)); return cause

def scenario_tls12():
    c, k = mkcert()
    for via in ("direct", "proxy"):
        # control: a TLS 1.3 server is reached by the same reader (it gets as far as an HTTP request)
        for label, maxv in (("control, TLS 1.3 server", None), ("server capped at TLS 1.2", ssl.TLSVersion.TLSv1_2)):
            o = Origin(c, k, maxv); px = Proxy(o.port) if via == "proxy" else None
            extra = ["--trust-ca-file", c] + (["--trust-proxy", "http://127.0.0.1:%d" % px.port] if px else [])
            rd = Reader("https://localhost:%d/tspa-service/tspa/v1" % o.port, extra, name="tls12-%s-%d" % (via, bool(maxv)))
            try:
                if not rd.wait_up(): die("the reader did not start: %s" % rd.log()[-2:])
                if maxv is None:
                    end = time.time() + 15
                    while o.requests == 0 and time.time() < end: time.sleep(0.2)
                    if o.requests == 0: die("control (%s): the reader never got a request through to a TLS 1.3 server: %s" % (via, rd.log()[-2:]))
                    ok("control (%s): a TLS 1.3 server is reached (%s, %d request)" % (via, o.versions[0], o.requests))
                else:
                    cause = failure_record(rd, "%s, %s" % (label, via))
                    time.sleep(1)
                    if o.requests: die("%s (%s): a request was delivered over TLS 1.2" % (label, via))
                    if o.versions and o.versions[-1] != "TLSv1.2" and "TLSv1.3" in o.versions: die("unexpected TLS 1.3 handshake")
                    if not any(w in cause.lower() for w in ("protocol version", "tls", "handshake")): die("the cause does not name the handshake: %s" % cause)
                    expect_503(rd, "%s (%s)" % (label, via))
                    if via == "proxy" and not px.connects: die("no CONNECT reached the proxy")
            finally: rd.stop(); o.close(); px and px.close()
    # a TLS 1.2 client reaches the capped server (the scenario's precondition)
    o = Origin(c, k, ssl.TLSVersion.TLSv1_2)
    r = subprocess.run("echo | openssl s_client -tls1_2 -connect 127.0.0.1:%d -CAfile %s -servername localhost 2>&1" % (o.port, c), shell=True, capture_output=True, text=True)
    if "Protocol  : TLSv1.2" not in r.stdout and "TLSv1.2" not in r.stdout: die("a TLS 1.2 client does not reach the capped server: %s" % r.stdout[-200:])
    ok("precondition: a TLS 1.2 client completes a handshake with the capped server"); o.close()

def scenario_https_only():
    c, k = mkcert(); o = Origin(c, k)
    for extra, label in (([], "without a proxy"), (["--trust-proxy", "http://127.0.0.1:%d" % free_port()], "with a proxy")):
        rd = Reader("http://localhost:%d/tspa-service/tspa/v1" % o.port, extra + ["--trust-ca-file", c], name="http-" + label.replace(" ", "-"))
        try:
            try: rc = rd.p.wait(10)
            except subprocess.TimeoutExpired: die("%s: the reader started with an http:// list location" % label)
            if rc == 0: die("%s: exit 0 with an http:// location" % label)
            msg = " ".join(str(r.get("raw") or r.get("msg") or r) for r in rd.log())
            if "http" not in msg.lower() and "https" not in msg.lower(): die("%s: refused without naming the scheme: %s" % (label, msg[:200]))
            ok("%s: an http:// location is refused at start-up (exit %d), recorded: %s" % (label, rc, msg[:160]))
        finally: rd.stop()
    # control: the same configuration with https starts
    rd = Reader("https://localhost:%d/tspa-service/tspa/v1" % o.port, ["--trust-ca-file", c], name="https-control")
    try:
        if not rd.wait_up(): die("control: https did not start: %s" % rd.log()[-2:])
        ok("control: the same location with https starts")
    finally: rd.stop()
    if o.requests: print("note: control read reached the origin %d time(s)" % o.requests)

def scenario_proxy(kind):
    c, k = mkcert(); o = Origin(c, k)
    good = Proxy(o.port)           # a working proxy, offered only through the environment: it must never be used
    dead_port = free_port() if kind == "proxy-down" else None
    bad = Proxy(o.port, mode="unavailable") if kind == "channel-down" else None
    pport = dead_port or bad.port
    env = {"HTTPS_PROXY": "http://127.0.0.1:%d" % good.port, "https_proxy": "http://127.0.0.1:%d" % good.port, "ALL_PROXY": "http://127.0.0.1:%d" % good.port}
    rd = Reader("https://localhost:%d/tspa-service/tspa/v1" % o.port, ["--trust-ca-file", c, "--trust-proxy", "http://127.0.0.1:%d" % pport], env=env, name=kind)
    try:
        if not rd.wait_up(): die("the reader did not start: %s" % rd.log()[-2:])
        cause = failure_record(rd, kind)
        time.sleep(1.5)
        if o.accepts: die("%s: a connection reached the origin directly (%d accepted)" % (kind, o.accepts))
        if good.connects: die("%s: the environment's proxy was used: %s" % (kind, good.connects))
        ok("%s: no connection to the origin by any other path (direct 0, environment proxy 0 CONNECTs)" % kind)
        if kind == "channel-down" and not bad.connects: die("the read did not go to the proxy (the tunnel port)")
        expect_503(rd, kind)
    finally: rd.stop()
    # control: with a working proxy the same reader reaches the origin through it, and only through it
    p2 = Proxy(o.port)
    rd = Reader("https://localhost:%d/tspa-service/tspa/v1" % o.port, ["--trust-ca-file", c, "--trust-proxy", "http://127.0.0.1:%d" % p2.port], name=kind + "-control")
    try:
        end = time.time() + 15
        while not o.requests and time.time() < end: time.sleep(0.2)
        if not p2.connects or not o.requests: die("control: with a working proxy the origin was not reached through it: %s" % rd.log()[-2:])
        ok("control: with a working proxy the origin is reached through a CONNECT (%s)" % p2.connects[0])
    finally: rd.stop()

def scenario_no_list():
    c, k = mkcert(); o = Origin(c, k, stall=True)
    rd = Reader("https://localhost:%d/tspa-service/tspa/v1" % o.port, ["--trust-ca-file", c], name="nolist", refresh="30s")
    try:
        if not rd.wait_up(): die("the reader did not start")
        end = time.time() + 10
        while not o.accepts and time.time() < end: time.sleep(0.1)
        if not o.accepts: die("the first read never started")
        ok("the first read is pending (the origin accepted the connection and says nothing)")
        dt = expect_503(rd, "no list held, first read pending")
        if dt > 1.0: die("the refusal waited %.2f s for a read" % dt)
        ok("answered without waiting for the read (%.2f s)" % dt)
    finally: rd.stop()

S = {"tls12": scenario_tls12, "https-only": scenario_https_only, "proxy-down": lambda: scenario_proxy("proxy-down"),
     "channel-down": lambda: scenario_proxy("channel-down"), "no-list-yet": scenario_no_list}
if len(sys.argv) != 2 or sys.argv[1] not in S: print("usage: reader_harness.py {%s}" % "|".join(S)); sys.exit(2)
S[sys.argv[1]]()
