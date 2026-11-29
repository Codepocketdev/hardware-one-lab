import os, sys, subprocess

repo = os.environ.get("CASHU_ME_DIR", os.path.expanduser("~/cashu.me"))
os.chdir(repo)
br = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True).stdout.strip()
if br != "feat/external-signer":
    sys.exit("on branch %r, expected feat/external-signer; nothing changed" % br)

HELPER = "src/js/externalSigner.ts"
if os.path.exists(HELPER):
    sys.exit(HELPER + " already exists; nothing changed")

P2PK = "src/stores/p2pk.ts"
WALLET = "src/stores/wallet.ts"
RECV = "src/stores/receiveTokensStore.ts"

STATE_OLD = r'''    showP2PKData: {} as P2PKKey,
  }),'''
STATE_NEW = r'''    showP2PKData: {} as P2PKKey,
    // External signer: a hardware device behind a local service. Opt-in. Set
    // localStorage "cashu.p2pk.externalSignerUrl" (e.g. http://127.0.0.1:8765)
    // and reload. The public key is fetched from the service on each receive.
    externalSignerUrl: useLocalStorage<string>(
      "cashu.p2pk.externalSignerUrl",
      ""
    ),
    externalSignerPubkey: "",
  }),'''

HAVE_OLD = r'''    haveThisKey: function (key: string) {
      return !!this.findKey(key);
    },'''
HAVE_NEW = r'''    haveThisKey: function (key: string) {
      return !!this.findKey(key) || this.isExternalKey(key);
    },
    isExternalKey: function (key: string) {
      return (
        !!this.externalSignerPubkey &&
        sameXOnlyKey(this.externalSignerPubkey, key)
      );
    },
    refreshExternalSigner: async function () {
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

W_OLD1 = r'''        const privkey = receiveStore.receiveData.p2pkPrivateKey;
        let proofs: Proof[];'''
W_NEW1 = r'''        const privkey = receiveStore.receiveData.p2pkPrivateKey;
        // external signer: add the device's signatures to the witnesses first
        const tokenToReceive = await addExternalSignatures(
          receiveStore.receiveData.tokensBase64
        );
        let proofs: Proof[];'''
W_OLD2 = r'''                .receive(receiveStore.receiveData.tokensBase64)
                .asDeterministic()
                .privkey(privkey)'''
W_NEW2 = r'''                .receive(tokenToReceive)
                .asDeterministic()
                .privkey(privkey)'''

R_OLD = "      // get the private key for the token we want to receive if it is locked with P2PK\n"
R_NEW = "      await useP2PKStore().refreshExternalSigner();\n" + R_OLD

HELPER_TS = r'''import { getEncodedToken } from "@cashu/cashu-ts";
import token from "src/js/token";
import { useP2PKStore } from "stores/p2pk";

const xOnly = (k: unknown) =>
  typeof k === "string" && /^0[23][0-9a-f]{64}$/i.test(k)
    ? k.slice(2).toLowerCase()
    : "";

// Keys named by a P2PK secret (data + pubkeys tag) and how many must sign.
// Returns null for anything the external signer should not handle.
function lockInfo(secret: string) {
  try {
    const s = JSON.parse(secret);
    if (s[0] !== "P2PK" || !s[1] || typeof s[1].data !== "string") return null;
    const tags: string[][] = s[1].tags || [];
    const flag = tags.find((t) => t[0] === "sigflag");
    if (flag && flag[1] !== "SIG_INPUTS") return null;
    const pubkeys = tags.find((t) => t[0] === "pubkeys");
    const nSigs = tags.find((t) => t[0] === "n_sigs");
    return {
      keys: [s[1].data, ...(pubkeys ? pubkeys.slice(1) : [])],
      need: nSigs ? parseInt(nSigs[1], 10) || 1 : 1,
    };
  } catch {
    return null;
  }
}

async function requestSignature(url: string, secret: string): Promise<string> {
  const res = await fetch(url + "/sign", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ secret }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || !body.signature) {
    throw new Error("external signer: " + (body.error || res.status));
  }
  return body.signature;
}

function existingSignatures(witness: unknown): string[] {
  try {
    const w = typeof witness === "string" ? JSON.parse(witness) : witness;
    return Array.isArray((w as any)?.signatures) ? (w as any).signatures : [];
  } catch {
    return [];
  }
}

// For every proof whose lock names the external signer's key, ask the signer
// (the device shows the secret and waits for a button press) and put the
// signature in the proof's witness. Returns the re-encoded token.
export async function addExternalSignatures(encoded: string): Promise<string> {
  const p2pk = useP2PKStore();
  if (!p2pk.externalSignerPubkey) return encoded;
  const tokenJson: any = await token.decodeFull(encoded);
  if (!tokenJson) return encoded;
  const proofs: any[] = token.getProofs(tokenJson);
  let changed = false;
  for (const proof of proofs) {
    const info = lockInfo(proof.secret);
    if (!info || !info.keys.some((k) => p2pk.isExternalKey(k))) continue;
    const owned = info.keys.filter((k) =>
      p2pk.p2pkKeys.some((m) => xOnly(m.publicKey) === xOnly(k))
    ).length;
    if (owned >= info.need) continue; // software keys alone are enough
    const signature = await requestSignature(
      p2pk.externalSignerUrl,
      proof.secret
    );
    proof.witness = {
      signatures: [...existingSignatures(proof.witness), signature],
    };
    changed = true;
  }
  if (!changed) return encoded;
  return getEncodedToken({ ...tokenJson, proofs });
}
'''

def edit(path, pairs, prepend=""):
    s = open(path, encoding="utf-8").read()
    for old, new in pairs:
        if s.count(old) != 1:
            sys.exit("%s: anchor not found exactly once: %r; nothing changed" % (path, old[:70]))
    for old, new in pairs:
        s = s.replace(old, new)
    return prepend + s

new_p2pk = edit(P2PK, [(STATE_OLD, STATE_NEW), (HAVE_OLD, HAVE_NEW)])
new_wallet = edit(WALLET, [(W_OLD1, W_NEW1), (W_OLD2, W_NEW2)],
                  'import { addExternalSignatures } from "src/js/externalSigner";\n')
new_recv = edit(RECV, [(R_OLD, R_NEW)])

for p in (P2PK, WALLET, RECV):
    open(p + ".pre-signer", "w", encoding="utf-8").write(open(p, encoding="utf-8").read())
open(P2PK, "w", encoding="utf-8").write(new_p2pk)
open(WALLET, "w", encoding="utf-8").write(new_wallet)
open(RECV, "w", encoding="utf-8").write(new_recv)
open(HELPER, "w", encoding="utf-8").write(HELPER_TS)
print("done. backups: *.pre-signer. Review with: git diff --stat && git diff")
