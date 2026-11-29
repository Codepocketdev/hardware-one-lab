#!/usr/bin/env python3
"""Mint proofs locked to the device key ALONE on a LOCAL test mint (fake funds).
For the wallet-hook edge tests. Run on the PC next to the other cashu_*.py scripts.
  python cashu_lock_token.py --mint http://127.0.0.1:3338 [--amounts 4,2]
Each proof gets its own lock (device key, no tags, no wallet key). Prints one cashuA token.
Paste it into the dev wallet: the device should be asked once per proof,
showing "Needs 1 of 1 keys".
"""
import sys, os, json, base64
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cashu_sign as cs
from cashu_2of2_test import is_local
from cashu_tags_test import mk, mint_setup, mint_proof


def main():
    a = sys.argv[1:]
    if "--mint" not in a:
        sys.exit(__doc__)
    mint = a[a.index("--mint") + 1].rstrip("/")
    if not is_local(mint) and "--allow-remote" not in a:
        sys.exit("refusing %s: not a local mint." % mint)
    amounts = [8]
    if "--amounts" in a:
        amounts = [int(x) for x in a[a.index("--amounts") + 1].split(",")]
    for x in amounts:
        if x <= 0 or x & (x - 1):
            sys.exit("each amount must be a power of 2")
    dev = cs.get_pub()
    print("device key:", dev)
    proofs = []
    for amt in amounts:
        kid, fee_ppk, keys = mint_setup(mint, amt)
        c = {"mint": mint, "kid": kid, "keys": keys, "amount": amt, "ot": amt}
        proofs.append(mint_proof(c, mk(dev, [])))
        print("minted %d sat locked to the device key" % amt)
    tok = "cashuA" + base64.urlsafe_b64encode(json.dumps(
        {"token": [{"mint": mint, "proofs": proofs}], "unit": "sat"},
        separators=(",", ":")).encode()).decode().rstrip("=")
    print("\nToken (%d proof(s), needs the device only):\n%s" % (len(proofs), tok))


if __name__ == "__main__":
    main()
