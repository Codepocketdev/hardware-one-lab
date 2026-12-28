#!/usr/bin/env python3
"""NUT-XX SignRequest handling for cashu_signer.py (draft: cashubtc/nuts#493).
No device access here: the caller passes the signing function, so this can be
tested without a Trezor. Every input is checked before the first button press."""
import json

MALFORMED = ("secret too short", "not a p2pk", "need one data", "need one tags",
             "bad data field", "bad lock key", "bad tags", "bad tag", "repeated tag",
             "bad sigflag", "unknown sigflag", "bad n_sigs", "bad pubkeys", "bad refund",
             "duplicate key", "tag has no value", "n_sigs too high",
             "n_sigs_refund too high")

def error(rid, code, msg, status=403):
    return status, {"v": 1, "id": rid, "error": {"code": code, "message": str(msg)}}

def classify(msg):
    m = str(msg).lower()
    if "cancel" in m: return "cancelled"
    if "locked to another key" in m: return "not_signer"
    if any(x in m for x in MALFORMED): return "malformed"
    return "unsupported"

def xonly(k):
    k = str(k).lower()
    return k[2:] if len(k) == 66 and k[:2] in ("02", "03") else None

def our_key(d, dev):
    keys = [d.get("data")]
    for t in d.get("tags", []):
        if isinstance(t, list) and t and t[0] == "pubkeys":
            keys += t[1:]
    return dev in {xonly(k) for k in keys}

def check(req, dev):
    """Return (error, secrets). error is a (status, body) pair or None."""
    if not isinstance(req, dict):
        return error(None, "malformed", "request must be an object", 400), None
    rid = req.get("id")
    if not isinstance(rid, str) or not rid:
        return error(None, "malformed", "id must be a non-empty string", 400), None
    if req.get("v") != 1:
        return error(rid, "unsupported", "only version 1 is supported"), None
    if req.get("op") not in ("swap", "melt"):
        return error(rid, "malformed", "op must be swap or melt", 400), None
    ins = req.get("inputs")
    if not isinstance(ins, list) or not ins:
        return error(rid, "malformed", "inputs must be a non-empty array", 400), None
    return None, [i.get("secret") if isinstance(i, dict) else None for i in ins]

def check_secrets(rid, secrets, dev):
    for i, s in enumerate(secrets):
        if not isinstance(s, str):
            return error(rid, "malformed", "input %d: secret must be a string" % i, 400)
        if len(s) > 600:
            return error(rid, "too_large", "input %d: secret is too long to show" % i)
        if len(s) < 60:
            return error(rid, "malformed", "input %d: secret too short" % i, 400)
        if any(ord(c) < 0x20 or ord(c) > 0x7e or c == "\\" for c in s):
            return error(rid, "unsupported", "input %d: printable ASCII, no backslash" % i)
        try:
            kind, d = json.loads(s)
            if kind != "P2PK" or not isinstance(d, dict):
                return error(rid, "unsupported", "input %d: not a P2PK secret" % i)
            if any(isinstance(t, list) and t[:1] == ["sigflag"] and "SIG_ALL" in t
                   for t in d.get("tags", [])):
                return error(rid, "unsupported", "input %d: SIG_ALL not supported" % i)
            if not our_key(d, dev):
                return error(rid, "not_signer", "input %d: device key not in data or pubkeys" % i)
        except Exception:
            return error(rid, "malformed", "input %d: not valid NUT-10 JSON" % i, 400)
    return None

def run(req, dev, sign_fn):
    """Check the whole request, then sign each input in order. Returns (status, body)."""
    bad, secrets = check(req, dev)
    if bad: return bad
    rid = req["id"]
    bad = check_secrets(rid, secrets, dev)
    if bad: return bad
    sigs = []
    for i, s in enumerate(secrets):
        try:
            sig = sign_fn(s)
        except (Exception, SystemExit) as e:
            code = classify(e)
            if code == "malformed": status = 400
            elif code == "unsupported" and ("no trezor device" in str(e).lower() or "no device" in str(e).lower()): status = 503
            else: status = 403
            return error(rid, code, e, status)
        sigs.append({"input": i, "sig": sig})
    return 200, {"v": 1, "id": rid, "pubkey": dev, "signatures": sigs}
