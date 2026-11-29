#!/usr/bin/env python3
"""2-of-3 for cashu.me on a LOCAL test mint (fake funds).
Lock: data = device key, pubkeys = cashu.me key + a throwaway third key, n_sigs 2.
Run on the PC next to cashu_sign.py, cashu_2of2_test.py and cashu_tags_test.py.
  python cashu_2of3_cashume.py --mint http://127.0.0.1:3338 --second-key <66 hex cashu.me pubkey>
  python cashu_2of3_cashume.py --mint http://127.0.0.1:3338 --spend-backup 2of3_recovery_XXXX.json
First form mints 2 proofs: it prints a token for cashu.me (spent through the bridge) and
saves the second proof plus the third key's PRIVATE key in a recovery file (fake funds only).
Second form spends that second proof with device + third key, without cashu.me.
"""
import sys, os, json, math, base64, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cashu_sign as cs
from cashu_2of2_test import schnorr_sign, new_key, is_local
from cashu_tags_test import mk, mint_setup, mint_proof, swap, digest_of


def main():
    a = sys.argv[1:]
    if "--mint" not in a or not ("--second-key" in a or "--spend-backup" in a):
        sys.exit(__doc__)
    mint = a[a.index("--mint") + 1].rstrip("/")
    if not is_local(mint) and "--allow-remote" not in a:
        sys.exit("refusing %s: not a local mint." % mint)
    amount = int(a[a.index("--amount") + 1]) if "--amount" in a else 8
    kid, fee_ppk, keys = mint_setup(mint, amount)
    ot = amount - math.ceil(fee_ppk / 1000)
    if ot <= 0:
        sys.exit("amount too small for the fee")
    c = {"mint": mint, "kid": kid, "keys": keys, "amount": amount, "ot": ot}
    dev = cs.get_pub()
    print("device key:", dev)

    if "--spend-backup" in a:
        rec = json.load(open(a[a.index("--spend-backup") + 1]))
        proof = rec["proof"]
        d_c = int(rec["third_key_priv"], 16)
        print("Spending proof 2 with device + third key (no cashu.me). Review on the device.")
        sig_dev = cs.sign(proof["secret"])
        sig_c = schnorr_sign(d_c, digest_of(proof["secret"])).hex()
        st, body, n = swap(c, proof, [sig_dev, sig_c])
        ok = st == 200 and len(body.get("signatures", [])) == n
        print("%s  device + third key: HTTP %d" % ("PASS" if ok else "FAIL", st))
        if not ok:
            print(json.dumps(body)[:200])
        sys.exit(0 if ok else 1)

    second = a[a.index("--second-key") + 1].lower()
    if len(second) != 66 or second[:2] not in ("02", "03"):
        sys.exit("--second-key must be a 66 hex compressed public key")
    d_c, x_c = new_key()
    tags = [["pubkeys", second, "02" + x_c], ["n_sigs", "2"]]
    s1, s2 = mk(dev, tags), mk(dev, tags)
    print("secret (%d chars): %s" % (len(s1), s1))
    p1, p2 = mint_proof(c, s1), mint_proof(c, s2)
    rec = "2of3_recovery_%s.json" % time.strftime("%Y%m%d-%H%M%S")
    json.dump({"mint": mint, "proof": p2, "third_key_priv": "%064x" % d_c,
               "third_key_pub": "02" + x_c}, open(rec, "w"))
    tok = "cashuA" + base64.urlsafe_b64encode(json.dumps(
        {"token": [{"mint": mint, "proofs": [p1]}], "unit": "sat"},
        separators=(",", ":")).encode()).decode().rstrip("=")
    print("\nMinted 2 proofs of %d sat. Recovery file (contains a private key): %s" % (amount, rec))
    print("\nToken for cashu.me (needs 2 of 3: device, cashu.me key, third key):\n" + tok)


if __name__ == "__main__":
    main()
