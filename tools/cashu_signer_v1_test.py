#!/usr/bin/env python3
"""Host tests for cashu_signer_v1.py. No Trezor: signing is a stub.
  python cashu_signer_v1_test.py"""
import os, sys, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cashu_signer_v1 as v1

DEV = "a" * 64
OTHER = "02" + "d" * 64
calls, results = [], []

def secret(key="02" + DEV, tags=None, nonce="b" * 64, kind="P2PK"):
    return json.dumps([kind, {"nonce": nonce, "data": key, "tags": tags or []}],
                      separators=(",", ":"))

def req(*secrets, **kw):
    r = {"v": 1, "id": "r1", "op": "swap", "inputs": [
        {"amount": 1, "id": "00", "secret": s, "C": "02" + "c" * 64} for s in secrets]}
    r.update(kw); return r

def stub(s):
    calls.append(s); return "ab" * 64

def failing(msg):
    def f(s): raise SystemExit(msg)
    return f

def go(r, fn=stub):
    del calls[:]; return v1.run(r, DEV, fn)

def t(name, ok):
    results.append(bool(ok)); print(("PASS  " if ok else "FAIL  ") + name)

st, b = go(req(secret()))
t("valid request signed", st == 200 and b["id"] == "r1" and b["pubkey"] == DEV
  and b["signatures"] == [{"input": 0, "sig": "ab" * 64}])
st, b = go(req(secret(), secret(nonce="e" * 64)))
t("two inputs, indices 0 and 1", st == 200 and [x["input"] for x in b["signatures"]] == [0, 1])
st, b = go(req(secret(OTHER, [["pubkeys", "03" + DEV], ["n_sigs", "2"]])))
t("device key in pubkeys", st == 200)
st, b = go(req(secret(OTHER)))
t("other key: not_signer, id echoed, nothing signed",
  b["error"]["code"] == "not_signer" and b["id"] == "r1" and calls == [])
st, b = go(req(secret(), secret(OTHER)))
t("one bad input: whole request refused, no button press",
  b["error"]["code"] == "not_signer" and calls == [])
st, b = go(req(secret(tags=[["sigflag", "SIG_ALL"]])))
t("SIG_ALL: unsupported", b["error"]["code"] == "unsupported" and calls == [])
st, b = go(req("x" * 601))
t("601 characters: too_large", b["error"]["code"] == "too_large")
st, b = go(req(secret(nonce="b" * 63 + "\\")))
t("backslash: unsupported", b["error"]["code"] == "unsupported")
st, b = go(req("z" * 80))
t("not JSON: malformed", b["error"]["code"] == "malformed" and st == 400)
st, b = go(req(secret(kind="HTLC")))
t("not P2PK: unsupported", b["error"]["code"] == "unsupported")
st, b = go(req(secret(), v=2))
t("version 2: unsupported", b["error"]["code"] == "unsupported")
r = req(secret()); del r["id"]
st, b = go(r)
t("missing id: malformed, id null", b["error"]["code"] == "malformed" and b["id"] is None)
st, b = go(req(secret(), op="burn"))
t("bad op: malformed", b["error"]["code"] == "malformed")
st, b = go(req(secret()), failing("device: Action cancelled by user"))
t("cancel maps to cancelled", b["error"]["code"] == "cancelled")
st, b = go(req(secret()), failing("device: Repeated tag"))
t("firmware 'Repeated tag': malformed", b["error"]["code"] == "malformed")
st, b = go(req(secret()), failing("device: Locked to another key"))
t("firmware 'Locked to another key': not_signer", b["error"]["code"] == "not_signer")
st, b = go(req(secret()), failing("device: no device found"))
t("no device: HTTP 503", st == 503)
print("\nPASS %d  FAIL %d" % (sum(results), len(results) - sum(results)))
sys.exit(0 if all(results) else 1)
