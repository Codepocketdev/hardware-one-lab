import os, sys, subprocess

repo = os.environ.get("CASHU_ME_DIR", os.path.expanduser("~/cashu.me"))
os.chdir(repo)
br = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True).stdout.strip()
if br != "feat/external-signer":
    sys.exit("on branch %r, expected feat/external-signer; nothing changed" % br)

P2PK = "src/stores/p2pk.ts"
TI = "src/components/TokenInformation.vue"

P_OLD = r'''    refreshExternalSigner: async function () {
      this.externalSignerPubkey = "";
      if (!this.externalSignerUrl) return;
      try {
        const ctl = new AbortController();
        const timer = setTimeout(() => ctl.abort(), 1500);
        const res = await fetch(this.externalSignerUrl + "/pubkey", {
          signal: ctl.signal,
        });
        clearTimeout(timer);
        const pk = (await res.json()).pubkey;
        if (xOnly(pk)) this.externalSignerPubkey = pk;
      } catch {
        // signer not running: behave like a normal wallet
      }
    },'''
P_NEW = r'''    refreshExternalSigner: async function () {
      if (!this.externalSignerUrl) {
        this.externalSignerPubkey = "";
        return;
      }
      let found = "";
      try {
        const ctl = new AbortController();
        const timer = setTimeout(() => ctl.abort(), 1500);
        const res = await fetch(this.externalSignerUrl + "/pubkey", {
          signal: ctl.signal,
        });
        clearTimeout(timer);
        const pk = (await res.json()).pubkey;
        if (xOnly(pk)) found = pk;
      } catch {
        // signer not running: behave like a normal wallet
      }
      // assign once, so the key does not flicker while the fetch is pending
      this.externalSignerPubkey = found;
    },'''

T_OLD1 = r'''      handler(newProofs) {
        if (newProofs && newProofs.length > 0) {
          const locked = this.isLocked(newProofs);'''
T_NEW1 = r'''      async handler(newProofs) {
        if (newProofs && newProofs.length > 0) {
          // the external signer's key must be known before the lock check
          await this.refreshExternalSigner();
          const locked = this.isLocked(newProofs);'''
T_OLD2 = r'''    ...mapActions(useP2PKStore, ["isLocked", "isLockedToUs"]),'''
T_NEW2 = r'''    ...mapActions(useP2PKStore, [
      "isLocked",
      "isLockedToUs",
      "refreshExternalSigner",
    ]),'''

def edit(path, pairs):
    s = open(path, encoding="utf-8").read()
    for old, new in pairs:
        if s.count(old) != 1:
            sys.exit("%s: anchor not found exactly once: %r; nothing changed" % (path, old[:70]))
    for old, new in pairs:
        s = s.replace(old, new)
    return s

new_p = edit(P2PK, [(P_OLD, P_NEW)])
new_t = edit(TI, [(T_OLD1, T_NEW1), (T_OLD2, T_NEW2)])
for p in (P2PK, TI):
    open(p + ".pre-early", "w", encoding="utf-8").write(open(p, encoding="utf-8").read())
open(P2PK, "w", encoding="utf-8").write(new_p)
open(TI, "w", encoding="utf-8").write(new_t)
print("done. backups: *.pre-early. Review with: git diff")
