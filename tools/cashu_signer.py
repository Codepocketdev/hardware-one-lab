#!/usr/bin/env python3
"""Local signer service: lets a wallet page ask the Trezor to sign a Cashu P2PK secret.
Run on the PC with the Trezor attached, next to cashu_sign.py.
  python cashu_signer.py [--port 8765] [--allow-origin http://localhost:9000]
  GET  /pubkey             -> {"pubkey": "02<x-only hex>"}
  POST /sign {"secret": s} -> {"signature": "<128 hex>"}  after review and button press
Binds to 127.0.0.1 only. A browser request is accepted only from an allowed origin.
It signs the secret only (SIG_INPUTS): the device cannot show amounts or outputs.
"""
import sys, os, json, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cashu_sign as cs
import cashu_signer_v1 as v1

LOCK = threading.Lock()
ALLOWED = {"http://localhost:9000", "http://127.0.0.1:9000",
           "http://localhost:3000", "http://127.0.0.1:3000"}


class H(BaseHTTPRequestHandler):
    dev = ""

    def log_message(self, *a):
        pass

    def origin(self):
        return self.headers.get("Origin")

    def origin_ok(self):
        o = self.origin()
        return o is None or o in ALLOWED

    def reply(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        o = self.origin()
        if o in ALLOWED:
            self.send_header("Access-Control-Allow-Origin", o)
            self.send_header("Vary", "Origin")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self):
        o = self.origin()
        if o not in ALLOWED:
            return self.reply(403, {"error": "origin not allowed"})
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", o)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.send_header("Vary", "Origin")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if not self.origin_ok():
            return self.reply(403, {"error": "origin not allowed"})
        if self.path.split("?")[0] == "/pubkey":
            return self.reply(200, {"pubkey": "02" + self.dev})
        self.reply(404, {"error": "not found"})

    def v1_sign(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            if n > 65536:
                return self.reply(413, {"error": "request too large"})
            req = json.loads(self.rfile.read(n))
        except Exception as e:
            st, obj = v1.error(None, "malformed", "bad request: %s" % e, 400)
            return self.reply(st, obj)
        print("signer: v1 request. Review each input on the device...")
        with LOCK:
            st, obj = v1.run(req, self.dev, cs.sign)
        print("signer: v1 done, status %d" % st)
        self.reply(st, obj)

    def do_POST(self):
        if not self.origin_ok():
            return self.reply(403, {"error": "origin not allowed"})
        if self.path.split("?")[0] == "/v1/sign":
            return self.v1_sign()
        if self.path.split("?")[0] != "/sign":
            return self.reply(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length", 0))
            if n > 4096:
                return self.reply(413, {"error": "request too large"})
            secret = json.loads(self.rfile.read(n))["secret"]
            if not isinstance(secret, str):
                raise ValueError("secret must be a string")
        except Exception as e:
            return self.reply(400, {"error": "bad request: %s" % e})
        print("signer: request for %d-char secret. Review on the device..." % len(secret))
        with LOCK:
            try:
                sig = cs.sign(secret)
            except (Exception, SystemExit) as e:
                print("signer: not signed:", e)
                return self.reply(403, {"error": str(e)})
        print("signer: signed")
        self.reply(200, {"signature": sig})


def main():
    a = sys.argv[1:]
    port = int(a[a.index("--port") + 1]) if "--port" in a else 8765
    for i, x in enumerate(a):
        if x == "--allow-origin":
            ALLOWED.add(a[i + 1].rstrip("/"))
    H.dev = cs.get_pub().lower()
    print("device key:", H.dev)
    print("signer on http://127.0.0.1:%d" % port)
    print("allowed origins:", ", ".join(sorted(ALLOWED)))
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()


if __name__ == "__main__":
    main()
