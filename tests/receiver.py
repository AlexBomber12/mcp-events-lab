import base64
import hashlib
import hmac
import json
import socket
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

def valid(key, mid, stamp, body, signature):
    mac = hmac.new(key, f"{mid}.{stamp}.".encode()+body, hashlib.sha256)
    expected = "v1,"+base64.b64encode(mac.digest()).decode()
    return any(hmac.compare_digest(expected, s) for s in signature.split())

class Receiver(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        h = self.headers
        raw = self.rfile.read(int(h["Content-Length"]))
        mid, stamp, sig = (h["webhook-"+x] for x in ("id","timestamp","signature"))
        assert h["Content-Type"] == "application/json"
        assert abs(int(stamp)-time.time()) < 15
        key = self.server.keys[self.path]
        assert valid(key, mid, stamp, raw, sig)
        assert not valid(key, mid, stamp, raw+b" ", sig)
        assert not valid(key, mid, stamp, raw, "v1,wrong")
        body = json.loads(raw)
        response = b""
        status = 200
        if body.get("type") == "verification":
            self.server.challenges.append(body["challenge"])
            if self.path == "/bad":
                response = b'{"challenge":"wrong"}'
            else:
                response = json.dumps({"challenge":body["challenge"]}).encode()
        else:
            assert mid == body["eventId"] and body["cursor"] is None
            self.server.events.append((self.path, h["X-MCP-Subscription-Id"], body, sig, stamp))
            plan = self.server.plan.get(self.path, [])
            status = plan.pop(0) if plan else 204
            if status == "timeout":
                time.sleep(3)
                return
            if status == "drop":
                self.connection.shutdown(socket.SHUT_RDWR)
                return
        if self.server.before:
            self.server.before(status)
        self.send_response(status)
        self.end_headers()
        self.wfile.write(response)

def receiver():
    s = ThreadingHTTPServer(("127.0.0.1",0),Receiver)
    s.before = None
    s.errors = []
    s.handle_error = lambda *args: s.errors.append("receiver failure")
    s.events, s.challenges, s.keys, s.plan = [], [], {}, {}
    Thread(target=s.serve_forever,daemon=True).start()
    return s
