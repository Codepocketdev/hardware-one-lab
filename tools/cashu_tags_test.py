#!/usr/bin/env python3
"""Tags test on a LOCAL test mint (fake funds), plus device-only refusal checks.
Run on the PC with the Trezor attached, next to cashu_sign.py and cashu_2of2_test.py.
  python cashu_tags_test.py --case refuse
  python cashu_tags_test.py --case devpub --mint http://127.0.0.1:3338
  python cashu_tags_test.py --case 2of3   --mint http://127.0.0.1:3338
devpub: data = software key A, pubkeys = device key, n_sigs 2 (device key is NOT the data key).
2of3:   data = software key A, pubkeys = device key + software key B, n_sigs 2.
refuse: malformed locks the device should refuse before any button prompt (no mint needed).
Refuses non-local mints unless --allow-remote is given.
"""
import sys, os, json, math, time, hashlib, secrets
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cashu_sign as cs
from cashu_2of2_test import schnorr_sign, new_key, is_local, call

results = []


def report(name, ok, note=""):
    results.append(ok)
    print("%-5s %-40s %s" % ("PASS" if ok else "FAIL", name, note[:80]))


def mk(data_x, tags):
    return json.dumps(["P2PK", {"nonce": secrets.token_hex(32), "data": "02" + data_x,
                                "tags": tags}], separators=(",", ":"))


def refuse_tests():
    dev = cs.get_pub()
    _, a = new_key()
    _, b = new_key()
    print("device key:", dev)
    print("Each lock below should be refused with NO button prompt.")
    print("If a review page appears, press the left button and note which case.\n")
    d2 = "02" + dev
    cases = [
        ("repeated pubkeys tag", [["pubkeys", d2], ["pubkeys", "02" + b], ["n_sigs", "2"]]),
        ("repeated n_sigs tag", [["pubkeys", d2], ["n_sigs", "2"], ["n_sigs", "2"]]),
        ("n_sigs zero", [["pubkeys", d2], ["n_sigs", "0"]]),
        ("n_sigs not a number", [["pubkeys", d2], ["n_sigs", "two"]]),
        ("n_sigs too high (3 of 2 keys)", [["pubkeys", d2], ["n_sigs", "3"]]),
        ("n_sigs with two values", [["pubkeys", d2], ["n_sigs", "1", "2"]]),
        ("04 prefix key in pubkeys", [["pubkeys", "04" + dev], ["n_sigs", "2"]]),
        ("truncated key in pubkeys", [["pubkeys", d2[:-2]], ["n_sigs", "2"]]),
        ("device key absent", [["pubkeys", "02" + b], ["n_sigs", "2"]]),
    ]
    for name, tags in cases:
        secret = mk(a, tags)
        try:
            cs.sign(secret)
            report(name, False, "device SIGNED it")
        except (Exception, SystemExit) as e:
            msg = str(e)
            ok = "cancel" not in msg.lower()
            report(name, ok, msg if ok else "a prompt appeared: " + msg)


def mint_setup(mint, amount):
    ks = [k for k in call(mint + "/v1/keysets")[1]["keysets"]
          if k["unit"] == "sat" and k.get("active", True)]
    if not ks:
        sys.exit("no active sat keyset")
    kid = ks[0]["id"]
    fee_ppk = ks[0].get("input_fee_ppk", 0)
    keys = [k for k in call(mint + "/v1/keys/" + kid)[1]["keysets"] if k["id"] == kid][0]["keys"]
    if str(amount) not in keys:
        sys.exit("keyset has no key for %d" % amount)
    return kid, fee_ppk, keys


def mint_proof(c, secret):
    mint, kid, keys, amount = c["mint"], c["kid"], c["keys"], c["amount"]
    st, q = call(mint + "/v1/mint/quote/bolt11", {"amount": amount, "unit": "sat"})
    if st != 200:
        sys.exit("quote failed: %s" % q)
    for _ in range(15):
        st, qs = call(mint + "/v1/mint/quote/bolt11/" + q["quote"])
        if qs.get("state") == "PAID" or qs.get("paid") is True:
            break
        time.sleep(1)
    else:
        sys.exit("quote not paid. Use a FakeWallet test mint.")
    r, B_ = cs.blind(secret)
    st, resp = call(mint + "/v1/mint/bolt11",
                    {"quote": q["quote"], "outputs": [{"amount": amount, "id": kid, "B_": B_}]})
    if st != 200:
        sys.exit("mint failed: %s" % resp)
    C = cs.unblind(resp["signatures"][0]["C_"], r, keys[str(amount)])
    return {"amount": amount, "id": kid, "secret": secret, "C": C}


def swap(c, proof, sigs):
    outs = []
    for b in range(c["ot"].bit_length()):
        if c["ot"] >> b & 1:
            rr, BB = cs.blind(secrets.token_hex(32))
            outs.append({"amount": 1 << b, "id": c["kid"], "B_": BB})
    inp = dict(proof)
    inp["witness"] = json.dumps({"signatures": sigs}, separators=(",", ":"))
    st, body = call(c["mint"] + "/v1/swap", {"inputs": [inp], "outputs": outs})
    return st, body, len(outs)


def reject(c, proof, name, sigs):
    st, body, _ = swap(c, proof, sigs)
    report("rejected: " + name, st != 200, "HTTP %d %s" % (st, json.dumps(body)[:50]))


def accept(c, proof, name, sigs):
    st, body, n = swap(c, proof, sigs)
    report("accepted: " + name, st == 200 and len(body.get("signatures", [])) == n,
           "HTTP %d" % st)


def digest_of(secret):
    return hashlib.sha256(secret.encode()).digest()


def case_devpub(c, dev):
    d_a, x_a = new_key()
    d_w, _ = new_key()
    secret = mk(x_a, [["pubkeys", "02" + dev], ["n_sigs", "2"]])
    print("secret (%d chars): %s" % (len(secret), secret))
    proof = mint_proof(c, secret)
    print("minted. On the device expect 'Needs 2 of 2 keys'. Review and press Sign.\n")
    dg = digest_of(secret)
    sig_dev = cs.sign(secret)
    sig_a = schnorr_sign(d_a, dg).hex()
    sig_w = schnorr_sign(d_w, dg).hex()
    print("--- spend attempts ---")
    reject(c, proof, "device signature only", [sig_dev])
    reject(c, proof, "software (data) signature only", [sig_a])
    reject(c, proof, "device + wrong second key", [sig_dev, sig_w])
    reject(c, proof, "same signature twice", [sig_dev, sig_dev])
    accept(c, proof, "device + software", [sig_dev, sig_a])
    reject(c, proof, "replay of spent proof", [sig_dev, sig_a])


def case_2of3(c, dev):
    d_a, x_a = new_key()
    d_b, x_b = new_key()
    d_w, _ = new_key()
    tags = [["pubkeys", "02" + dev, "02" + x_b], ["n_sigs", "2"]]
    s1, s2, s3 = mk(x_a, tags), mk(x_a, tags), mk(x_a, tags)
    print("secret (%d chars): %s" % (len(s1), s1))
    p1, p2, p3 = mint_proof(c, s1), mint_proof(c, s2), mint_proof(c, s3)
    print("minted 3 proofs. Device will ask twice; expect 'Needs 2 of 3 keys'.\n")
    print("--- proof 1: device + A ---")
    dg1 = digest_of(s1)
    dev1 = cs.sign(s1)
    reject(c, p1, "device signature only", [dev1])
    reject(c, p1, "A signature only", [schnorr_sign(d_a, dg1).hex()])
    reject(c, p1, "device + wrong key", [dev1, schnorr_sign(d_w, dg1).hex()])
    accept(c, p1, "device + A", [dev1, schnorr_sign(d_a, dg1).hex()])
    print("--- proof 2: device + B ---")
    dev2 = cs.sign(s2)
    accept(c, p2, "device + B", [dev2, schnorr_sign(d_b, digest_of(s2)).hex()])
    print("--- proof 3: A + B, no device ---")
    dg3 = digest_of(s3)
    accept(c, p3, "A + B (no device)", [schnorr_sign(d_a, dg3).hex(), schnorr_sign(d_b, dg3).hex()])


def main():
    a = sys.argv[1:]
    case = a[a.index("--case") + 1] if "--case" in a else None
    if case == "refuse":
        refuse_tests()
    elif case in ("devpub", "2of3") and "--mint" in a:
        mint = a[a.index("--mint") + 1].rstrip("/")
        amount = int(a[a.index("--amount") + 1]) if "--amount" in a else 8
        if not is_local(mint) and "--allow-remote" not in a:
            sys.exit("refusing %s: not a local mint." % mint)
        if amount & (amount - 1):
            sys.exit("amount must be a power of 2")
        dev = cs.get_pub()
        print("device key:", dev)
        kid, fee_ppk, keys = mint_setup(mint, amount)
        ot = amount - math.ceil(fee_ppk / 1000)
        if ot <= 0:
            sys.exit("amount too small for the fee")
        c = {"mint": mint, "kid": kid, "keys": keys, "amount": amount, "ot": ot}
        (case_devpub if case == "devpub" else case_2of3)(c, dev)
    else:
        sys.exit(__doc__)
    print("\nPASS %d  FAIL %d" % (sum(results), len(results) - sum(results)))
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
