#!/usr/bin/env python3
"""Try POST /v1/sign against a running cashu_signer.py with the Trezor attached.
  python cashu_signer_v1_try.py [--port 8765]
Case 1 needs button presses (a lock to the device key). Case 2 must be refused
with no press. Case 3: press Cancel on purpose and read the error message."""
import sys, json, secrets, urllib.request, urllib.error
a = sys.argv[1:]
port = a[a.index("--port") + 1] if "--port" in a else "8765"
base = "http://127.0.0.1:%s" % port
dev = json.load(urllib.request.urlopen(base + "/pubkey"))["pubkey"][2:]

def lock(key):
    return json.dumps(["P2PK", {"nonce": secrets.token_hex(32), "data": key, "tags": []}],
                      separators=(",", ":"))

def send(s):
    body = {"v": 1, "id": secrets.token_hex(8), "op": "swap",
            "inputs": [{"amount": 8, "id": "00", "secret": s, "C": "02" + "c" * 64}]}
    r = urllib.request.Request(base + "/v1/sign", data=json.dumps(body).encode(),
                               headers={"Content-Type": "application/json"})
    try: return 200, json.load(urllib.request.urlopen(r)), body["id"]
    except urllib.error.HTTPError as e: return e.code, json.load(e), body["id"]

def show(name, res):
    st, obj, rid = res
    print("%s -> HTTP %d, id echoed: %s" % (name, st, obj.get("id") == rid))
    print("   ", json.dumps(obj)[:300])

input("Case 1: a lock to the device key. Review on the device and press SIGN. Enter to send.")
show("1 valid", send(lock("02" + dev)))
input("Case 2: a lock to another key. It must be refused with no button press. Enter to send.")
show("2 other key", send(lock("02" + "d" * 64)))
input("Case 3: a lock to the device key. Press CANCEL on the device. Enter to send.")
show("3 cancel", send(lock("02" + dev)))
