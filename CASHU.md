# Cashu P2PK signer (experiment)

Lab only. Unsigned, unaudited firmware. Use throwaway keys and a test mint with fake funds. Not affiliated with SatoshiLabs or Trezor.

## What it does

The patched Model One can unlock Cashu ecash that is locked to its key (NUT-11, pay to public key). The device checks the lock, shows the raw secret page by page, and signs only after a button press. The key never leaves the device.

## Design

- Key: BIP-340 at m/44'/1237'/2'/0/0. This is a separate path from the Nostr key, so ecash and a Nostr identity are not linked.
- The lock key is the device x-only key with a 02 prefix.
- The signed message is sha256 of the proof secret string, exactly as received.
- Commands, sent inside Ping like the Nostr ones:
  - CASHUPUB returns the x-only key in hex.
  - CASHUSIG BEGIN <len>, CASHUSIG ADD <offset> <chunk>, CASHUSIG SIGN returns the 128-hex signature after approval.
- Limits: secret up to 600 bytes, printable ASCII, no backslashes.
- The device refuses a secret that is not a P2PK secret, has more than one data field, or is locked to any other key.
- Home screen: scripts/apply_cashu1.sh adds a CASHU SIGNER panel as a third mode after the clock and the Nostr signer panel. On the device, the right button cycles the clock, the Nostr signer panel and the Cashu signer panel, and the Cashu panel reads Ready.

## What was tested

- tools/cashu_device_test.py on the real device: 9 of 9 checks. The key differs from the Nostr key, signatures over sha256 of the secret verify for compact and spaced JSON, and five bad inputs are refused with the expected messages.
- tools/cashu_mint_test.py against a local Nutshell 0.18.2 mint with a fake Lightning backend: ecash locked to the device key was refused without a signature, then redeemed with a signature made on the device. The lock had no locktime tag.
- tools/cashu_import_token.py with a token created in cashu.me: four proofs locked to the device key, with compact JSON secrets and empty tags, were signed one by one on the device and redeemed at the local test mint. The wallet itself did not request the signatures.
- tools/cashu_standin_signer.py is a software stand-in signer that was used first to check the flow without hardware. It holds a public test key and must never hold real funds. The real-mint spend, the 28 device checks, the 2-of-2 tests and the bridge are described in the sections at the end of this file.

## Not tested

- SIG_ALL, other mints, wallets other than cashu.me, 2-of-3 and the refund path.
- Real funds beyond one 8 sat proof. Everything in this list used fake sats on a throwaway mint; the single real-mint spend is described below.
- Whether a lock really becomes spendable by anyone after its locktime passes. A test token is waiting for that.

## Limits and risks

- With SIG_INPUTS only the secret is signed, so the device cannot show the amount or the recipient. It shows the raw secret, which includes the lock key and any tags.
- Each proof needs its own approval, so a token with many proofs means many button presses.
- No Cashu wallet that I found can ask an external device to sign. The tests use separate scripts, so a wallet-side signer option is still missing.
- The mint must support NUT-11. A mint that does not may treat locked ecash as spendable by anyone, so check its info endpoint before locking.
- The Nutshell command line adds a one-day locktime by default. The test lock was created with that turned off by setting LOCKTIME_DELTA_SECONDS to 0.
- Flashing unsigned firmware wipes the seed, as with the rest of this project.

## Try it

Apply patches/03-mode-toggle.patch and patches/04-cashu.patch after 01 and 02 (build steps in README.md), build and flash a spare device, restore a throwaway test seed, then run python tools/cashu_device_test.py with the device attached.

## Real-mint test and refusal tests (22 November 2026)

- Real mint: an 8 sat cashuB token created in Minibits, locked to the device key, was spent on mint.minibits.cash with `tools/cashu_sign.py redeem --send`. The device showed the 171-character secret over 3 pages and signed on the last page. The mint accepted the witness with no fee and the new proofs were received in cashu.me. The device had a freshly generated seed.
- Newer mints use 33-byte keyset IDs while a cashuB token carries the first 8 bytes. The host tool looks up the full ID in the mint's keyset list before any request.
- `tools/cashu_negative_test.py`: 28 of 28 checks passed on the device (21 automatic refusals, cancel on the first and last page, a bare SIGN refused after each cancel, an approved signature valid for the secret and invalid for an altered secret and for another key).
- Patches 01 to 04 applied in order to the base commit reproduce the flashed firmware (layout2.c, fsm_msg_common.h, trezor.c identical).
- Not covered: DLEQ verification, several proofs on a real mint, other mints, SIG_ALL, wallets that ask the device to sign.

## 2-of-2 test (local test mint)

A token locked 2-of-2 (device key as `data`, a software key in the `pubkeys` tag, `n_sigs` = 2) was minted on a local Nutshell 0.18.2 test mint with a fake Lightning wallet. Script: `tools/cashu_2of2_test.py`. Result: PASS 6, FAIL 0.

- Rejected: device signature only, software signature only, device plus a wrong second key, the same signature twice.
- Accepted: device plus software signature.
- Rejected: replay of the spent proof.

Limits:

- Local test mint with fake funds. Not tried on a real mint.
- The second key is a software key, not hardware.
- The device key must be `data`. The firmware does not parse tags, so it cannot yet sign when its key is only in `pubkeys`.
- The firmware does not read `n_sigs`, so the display is the only check that the lock requires two signatures.

## 2-of-2 with cashu.me and a bridge (24 November 2026)

A token was minted on the local test mint, locked to the device key (`data`) plus a throwaway cashu.me public key (`pubkeys`), with `n_sigs` 2. cashu.me showed it as locked to it, and Receive failed with the mint's "not enough pubkeys (2) or signatures (1) present for n_sigs (2)".

`tools/cashu_bridge.py` then sat between cashu.me and the mint on the PC. When cashu.me sent its swap with one signature, the bridge asked the device to sign the same secret, the person pressed through the 4 pages and Sign, and the bridge added the device signature to the witness. The mint accepted both signatures and cashu.me received 7 sat (8 sat minus a 1 sat fee).

Limits:

- The bridge is a stand-in for a wallet hook. cashu.me never asked the device for anything; the bridge did.
- With `SIG_INPUTS` the signatures do not cover the swap outputs, and the device shows only the secret, so a malicious bridge or PC could send the money elsewhere after the button press.
- The bridge signs any input locked to the device key plus another key with `n_sigs` of 2 or more. It listens on 127.0.0.1 and refuses non-local upstreams. Use it on a local test mint only.
- Tested with one wallet and one proof.

## Signer service: POST /v1/sign (NUT-XX draft format)

`tools/cashu_signer.py` also serves the request and response format from the draft NUT (cashubtc/nuts#493) on `POST /v1/sign`. The older `POST /sign` with a bare secret still works.

A request has `v` 1, an `id`, `op` (`swap` or `melt`) and `inputs` with a `secret` each. Every input is checked before the first button press. The device then reviews and signs one input at a time. The response carries the same `id`, the x-only `pubkey` and one `{input, sig}` per input, or an `error` with a code of `cancelled`, `unsupported`, `not_signer`, `malformed` or `too_large`.

Tested on the device (24 to 28 December 2026): a valid request, a lock to another key (refused with no button press), a cancel, two inputs, a cancel on the second input (no signatures returned), and the device key only in the pubkeys tag. `tools/cashu_signer_v1_test.py` runs 17 host checks with a stubbed device. `tools/cashu_signer_v1_try.py` and `cashu_signer_v1_try2.py` drive the device by hand.

Limits: `SIG_INPUTS` only, and `SIG_ALL` locks are refused. The device cannot show that outputs are not covered, so requirement 11 of the draft is not met. The service signs only its own key's signatures, so a multi-key lock needs the other signers. No wallet sends this format yet, and the cashu.me hook still uses the secret-only endpoint.
