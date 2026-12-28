#!/usr/bin/env python3
"""More device cases for POST /v1/sign (service running, Trezor attached)."""
import sys, json, secrets, urllib.request, urllib.error
a = sys.argv[1:]
base = "http://127.0.0.1:%s" % (a[a.index("--port") + 1] if "--port" in a else "8765")
dev = json.load(urllib.request.urlopen(base + "/pubkey"))["pubkey"][2:]

def lock(data, tags=None):
    return json.dumps(["P2PK", {"nonce": secrets.token_hex(32), "data": data, "tags": tags or []}],
                      separators=(",", ":"))

def send(*ss):
    body = {"v": 1, "id": secrets.token_hex(8), "op": "swap", "inputs": [
        {"amount": 8, "id": "00", "secret": s, "C": "02" + "c" * 64} for s in ss]}
    r = urllib.request.Request(base + "/v1/sign", data=json.dumps(body).encode(),
                               headers={"Content-Type": "application/json"})
    try: return 200, json.load(urllib.request.urlopen(r)), body["id"]
    except urllib.error.HTTPError as e: return e.code, json.load(e), body["id"]

def show(name, res):
    st, obj, rid = res
    n = len(obj.get("signatures", []))
    print("%s -> HTTP %d, id echoed: %s, signatures: %d" % (name, st, obj.get("id") == rid, n))
    print("   ", json.dumps(obj.get("error", "ok"))[:200])

input("A: two inputs. Review and press SIGN on both. Enter to send.")
show("A two inputs", send(lock("02" + dev), lock("02" + dev)))
input("B: two inputs. Press SIGN on the first, CANCEL on the second. Enter to send.")
show("B cancel second", send(lock("02" + dev), lock("02" + dev)))
input("C: the device key only in pubkeys (n_sigs 2). Press SIGN. Enter to send.")
show("C pubkeys", send(lock("02" + "d" * 64, [["pubkeys", "02" + dev], ["n_sigs", "2"]])))
