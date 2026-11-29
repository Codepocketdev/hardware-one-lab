#!/usr/bin/env python3
"""Software-only SIG_ALL test on a LOCAL test mint (fake funds). No device needed.
  python cashu_sigall_test.py --mint http://127.0.0.1:3338
Mints 8 sat locked to software key A with sigflag SIG_ALL, then tries to swap it:
 - with a SIG_INPUTS-style signature (secret only)         -> should be refused
 - with a SIG_ALL signature, outputs changed after signing -> should be refused
 - with a correct SIG_ALL signature                        -> should be accepted
 - replay of the spent proof                               -> should be refused
Message signed (NUT-11 swap): input secret + C, then amount + B_ of each output.
"""
import sys, os, json, math, hashlib, secrets
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cashu_sign as cs
from cashu_2of2_test import schnorr_sign, new_key, is_local, call
from cashu_tags_test import mk, mint_setup, mint_proof

results = []


def report(name, ok, note=""):
    results.append(ok)
    print("%-5s %-46s %s" % ("PASS" if ok else "FAIL", name, note[:80]))


def make_outputs(c):
    outs = []
    for b in range(c["ot"].bit_length()):
        if c["ot"] >> b & 1:
            rr, BB = cs.blind(secrets.token_hex(32))
            outs.append({"amount": 1 << b, "id": c["kid"], "B_": BB})
    return outs


def sigall_digest(proof, outs):
    s = proof["secret"] + proof["C"]
    for o in outs:
        s += str(o["amount"]) + o["B_"]
    return hashlib.sha256(s.encode()).digest()


def swap(c, proof, outs, sig):
    inp = dict(proof)
    inp["witness"] = json.dumps({"signatures": [sig]}, separators=(",", ":"))
    return call(c["mint"] + "/v1/swap", {"inputs": [inp], "outputs": outs})


def main():
    a = sys.argv[1:]
    if "--mint" not in a:
        sys.exit(__doc__)
    mint = a[a.index("--mint") + 1].rstrip("/")
    amount = int(a[a.index("--amount") + 1]) if "--amount" in a else 8
    if not is_local(mint) and "--allow-remote" not in a:
        sys.exit("refusing %s: not a local mint." % mint)
    if amount & (amount - 1):
        sys.exit("amount must be a power of 2")
    kid, fee_ppk, keys = mint_setup(mint, amount)
    ot = amount - math.ceil(fee_ppk / 1000)
    c = {"mint": mint, "kid": kid, "keys": keys, "amount": amount, "ot": ot}
    d_a, x_a = new_key()
    secret = mk(x_a, [["sigflag", "SIG_ALL"]])
    print("secret (%d chars): %s" % (len(secret), secret))
    proof = mint_proof(c, secret)
    print("minted %d sat locked with SIG_ALL\n" % amount)

    outs = make_outputs(c)
    st, body = swap(c, proof, outs,
                    schnorr_sign(d_a, hashlib.sha256(secret.encode()).digest()).hex())
    report("refused: signature on the secret only", st != 200,
           "HTTP %d %s" % (st, json.dumps(body)[:50]))

    good = schnorr_sign(d_a, sigall_digest(proof, outs)).hex()
    other = make_outputs(c)
    st, body = swap(c, proof, other, good)
    report("refused: outputs changed after signing", st != 200,
           "HTTP %d %s" % (st, json.dumps(body)[:50]))

    st, body = swap(c, proof, outs, good)
    report("accepted: correct SIG_ALL signature",
           st == 200 and len(body.get("signatures", [])) == len(outs),
           "HTTP %d %s" % (st, "" if st == 200 else json.dumps(body)[:50]))

    st, body = swap(c, proof, outs, good)
    report("refused: replay of spent proof", st != 200,
           "HTTP %d %s" % (st, json.dumps(body)[:50]))
    print("\nPASS %d  FAIL %d" % (sum(results), len(results) - sum(results)))
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
