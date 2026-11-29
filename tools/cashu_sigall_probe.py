#!/usr/bin/env python3
"""Probe which SIG_ALL message layout a LOCAL mint accepts (software only, fake funds).
  python cashu_sigall_probe.py --mint http://127.0.0.1:3338
Mints one SIG_ALL proof, then tries several message layouts until the mint accepts one.
Failed swaps spend nothing, so one proof is enough.
"""
import sys, os, json, math, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cashu_sign as cs
from cashu_2of2_test import schnorr_sign, new_key, is_local
from cashu_tags_test import mk, mint_setup, mint_proof
from cashu_sigall_test import make_outputs, swap


def layouts(proof, outs):
    s, C = proof["secret"], proof["C"]
    amt_b = "".join(str(o["amount"]) + o["B_"] for o in outs)
    b_only = "".join(o["B_"] for o in outs)
    return [
        ("current spec: secret+C, then amount+B_", s + C + amt_b),
        ("older style: secret, then B_ only", s + b_only),
        ("secret, then amount+B_", s + amt_b),
        ("secret+C, then B_ only", s + C + b_only),
    ]


def main():
    a = sys.argv[1:]
    if "--mint" not in a:
        sys.exit(__doc__)
    mint = a[a.index("--mint") + 1].rstrip("/")
    if not is_local(mint) and "--allow-remote" not in a:
        sys.exit("refusing %s: not a local mint." % mint)
    amount = 8
    kid, fee_ppk, keys = mint_setup(mint, amount)
    ot = amount - math.ceil(fee_ppk / 1000)
    c = {"mint": mint, "kid": kid, "keys": keys, "amount": amount, "ot": ot}
    d_a, x_a = new_key()
    secret = mk(x_a, [["sigflag", "SIG_ALL"]])
    proof = mint_proof(c, secret)
    outs = make_outputs(c)
    print("minted 8 sat locked with SIG_ALL; trying message layouts\n")
    for name, msg in layouts(proof, outs):
        sig = schnorr_sign(d_a, hashlib.sha256(msg.encode()).digest()).hex()
        st, body = swap(c, proof, outs, sig)
        print("%-42s HTTP %d %s" % (name, st, "" if st == 200 else json.dumps(body)[:60]))
        if st == 200:
            print("\nACCEPTED layout: " + name)
            return
    print("\nNo layout accepted. Paste this output.")


if __name__ == "__main__":
    main()
