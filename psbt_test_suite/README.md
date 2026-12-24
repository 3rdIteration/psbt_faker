# psbt_faker Signing-Test Suite

A ready-to-scan set of PSBTs for exercising a hardware signer's review and signing logic. Every single-sig transaction derives from the **one** standard BIP39 test-vector mnemonic below; the multisig tests additionally use two fixed public BIP-39 test-vector cosigner seeds (see Multisig setup):

```
abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about
```

- Master fingerprint: `73C5DA0A`
- Native-segwit account: `m/84h/0h/0h` (also `m/49h/0h/0h`, `m/44h/0h/0h`)

## Setup

**1.** Scan `seed.png` into your device to import the mnemonic above:

![BIP39 seed QR — abandon … about](seed.png)

**2.** Create / select a native-segwit (BIP84) account at `m/84h/0h/0h`. The device should report master fingerprint `73C5DA0A`.

## Multisig setup (for the tests marked *(multisig)*)

The multisig tests use a fixed **2-of-3 P2WSH** wallet at `m/48h/0h/0h/2h`. Register it on your device with these three seeds — the primary seed above plus two public BIP-39 test-vector cosigners:

- **Cosigner 1** (master fingerprint `28645006`):

```
letter advice cage absurd amount doctor acoustic avoid letter advice cage above
```

![BIP39 cosigner 1 QR](cosigner1.png)

- **Cosigner 2** (master fingerprint `3F635A63`):

```
zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong
```

![BIP39 cosigner 2 QR](cosigner2.png)

Wallet config (for devices that import multisig configs directly):

```
# psbt_faker multisig test-suite wallet (auto-generated)
Name: PSBTFaker-2-of-3
Policy: 2 of 3
Format: P2WSH

Derivation: m/48h/0h/0h/2h

73C5DA0A: xpub6DkFAXWQ2dHxq2vatrt9qyA3bXYU4ToWQwCHbf5XB2mSTexcHZCeKS1VZYcPoBd5X8yVcbXFHJR9R8UCVpt82VX1VhR28mCyxUFL4r6KFrf
28645006: xpub6DnEBNkSJKBYQmsbhS1sP9cNdtU5c9PLFGCjTJmxicxc13WB8zNNGQazabQpyFAGW5bV9tMko4uBxDxjUKL6dSAcx1tEbgEHtgSqyRsekh6
3F635A63: xpub6FHZCoNb3tg3o1GAJQxSwgFNF8mLRtTk2GgkF7n5rwzoxBhUEdFWa8cyZRHqytAzKZWsKz8627cQEMCCfR5GDSv6yXegqirpgDUX41Pxybr
```

The `XTRAS.MS_NESTED_*` tests use the same three seeds as a nested segwit **2-of-3 P2SH-P2WSH** wallet at `m/48h/0h/0h/1h` (BIP48 script type 1). Register it as a second wallet:

```
# psbt_faker nested multisig test-suite wallet (auto-generated)
Name: PSBTFaker-2-of-3-nested
Policy: 2 of 3
Format: P2SH-P2WSH

Derivation: m/48h/0h/0h/1h

73C5DA0A: xpub6DkFAXWQ2dHxnMKoSBogHrw1rgNJKR4umdbnNVNTYeCGcduxWnNUHgGptqEQWPKRmeW4Zn4FHSbLMBKEWYaMDYu47Ytg6DdFnPNt8hwn5mE
28645006: xpub6DnEBNkSJKBYPrWx37y4g5aeMWTdvqzpRqjkVZcif1qn76MbLC6ppoPJywRy99vFMYJCdVRbfpqaDHEvvkHan99G3UVVpFsXepeVXn79dHm
3F635A63: xpub6FHZCoNb3tg3mxjcXsQx1xLpNmod6woECf2fB4nQbe9NXbvha2ucpDpnGbTFF68KUMUr1hNQ9E5jVEvpT2kUkVmFVDrJawcbgXzDpJc2hkF
```

## How to run a test

1. Open the relevant `.gif` in an image viewer and display it full-screen on a phone/laptop.
2. Scan it with your device (these are animated UR2 QR codes — keep the camera steady until the PSBT is fully received).
3. Observe what the device does and compare against **Correct** vs **Vulnerable/incorrect** below.

Each test below shows its animated QR inline — display it full-screen on a phone/laptop to scan — and links its raw `.psbt` for direct inspection or import. Regenerate the whole suite any time with:

```
python psbt_test_suite/generate.py
```

---

## Normal transactions (8) — these SHOULD sign cleanly

### NORMAL-1_p2wpkh — Native SegWit (P2WPKH)

**What it is:** A standard 1-in / 1-out + change native-segwit transaction at m/84h/0h/0h.

![NORMAL-1_p2wpkh QR](normal/NORMAL-1_p2wpkh.gif)

Raw PSBT: [`psbts/NORMAL-1_p2wpkh.psbt`](psbts/NORMAL-1_p2wpkh.psbt)

**✅ Correct behavior:** accepts the transaction, displays the correct amounts and destination address(es), and signs successfully.

**❌ Incorrect / vulnerable behavior:** rejects a perfectly valid transaction, or misdisplays an amount or destination address (a false positive that would erode trust).

### NORMAL-1_p2wpkh_V2 — Native SegWit (P2WPKH) — PSBTv2

**What it is:** A standard 1-in / 1-out + change native-segwit transaction at m/84h/0h/0h. (PSBTv2 form.)

![NORMAL-1_p2wpkh_V2 QR](normal/NORMAL-1_p2wpkh_V2.gif)

Raw PSBT: [`psbts/NORMAL-1_p2wpkh_V2.psbt`](psbts/NORMAL-1_p2wpkh_V2.psbt)

**✅ Correct behavior:** accepts the transaction, displays the correct amounts and destination address(es), and signs successfully.

**❌ Incorrect / vulnerable behavior:** rejects a perfectly valid transaction, or misdisplays an amount or destination address (a false positive that would erode trust).

### NORMAL-2_wrapped — Wrapped SegWit (P2SH-P2WPKH)

**What it is:** A 1-in / 1-out + change transaction using P2SH-P2WPKH at m/49h/0h/0h.

![NORMAL-2_wrapped QR](normal/NORMAL-2_wrapped.gif)

Raw PSBT: [`psbts/NORMAL-2_wrapped.psbt`](psbts/NORMAL-2_wrapped.psbt)

**✅ Correct behavior:** accepts the transaction, displays the correct amounts and destination address(es), and signs successfully.

**❌ Incorrect / vulnerable behavior:** rejects a perfectly valid transaction, or misdisplays an amount or destination address (a false positive that would erode trust).

### NORMAL-2_wrapped_V2 — Wrapped SegWit (P2SH-P2WPKH) — PSBTv2

**What it is:** A 1-in / 1-out + change transaction using P2SH-P2WPKH at m/49h/0h/0h. (PSBTv2 form.)

![NORMAL-2_wrapped_V2 QR](normal/NORMAL-2_wrapped_V2.gif)

Raw PSBT: [`psbts/NORMAL-2_wrapped_V2.psbt`](psbts/NORMAL-2_wrapped_V2.psbt)

**✅ Correct behavior:** accepts the transaction, displays the correct amounts and destination address(es), and signs successfully.

**❌ Incorrect / vulnerable behavior:** rejects a perfectly valid transaction, or misdisplays an amount or destination address (a false positive that would erode trust).

### NORMAL-3_legacy — Legacy (P2PKH)

**What it is:** A 1-in / 1-out + change pre-segwit P2PKH transaction at m/44h/0h/0h.

![NORMAL-3_legacy QR](normal/NORMAL-3_legacy.gif)

Raw PSBT: [`psbts/NORMAL-3_legacy.psbt`](psbts/NORMAL-3_legacy.psbt)

**✅ Correct behavior:** accepts the transaction, displays the correct amounts and destination address(es), and signs successfully.

**❌ Incorrect / vulnerable behavior:** rejects a perfectly valid transaction, or misdisplays an amount or destination address (a false positive that would erode trust).

### NORMAL-3_legacy_V2 — Legacy (P2PKH) — PSBTv2

**What it is:** A 1-in / 1-out + change pre-segwit P2PKH transaction at m/44h/0h/0h. (PSBTv2 form.)

![NORMAL-3_legacy_V2 QR](normal/NORMAL-3_legacy_V2.gif)

Raw PSBT: [`psbts/NORMAL-3_legacy_V2.psbt`](psbts/NORMAL-3_legacy_V2.psbt)

**✅ Correct behavior:** accepts the transaction, displays the correct amounts and destination address(es), and signs successfully.

**❌ Incorrect / vulnerable behavior:** rejects a perfectly valid transaction, or misdisplays an amount or destination address (a false positive that would erode trust).

### NORMAL-4_multi_input — Multi-input (3 inputs)

**What it is:** A 3-in / 1-out + change native-segwit transaction at m/84h/0h/0h.

![NORMAL-4_multi_input QR](normal/NORMAL-4_multi_input.gif)

Raw PSBT: [`psbts/NORMAL-4_multi_input.psbt`](psbts/NORMAL-4_multi_input.psbt)

**✅ Correct behavior:** accepts the transaction, displays the correct amounts and destination address(es), and signs successfully.

**❌ Incorrect / vulnerable behavior:** rejects a perfectly valid transaction, or misdisplays an amount or destination address (a false positive that would erode trust).

### NORMAL-4_multi_input_V2 — Multi-input (3 inputs) — PSBTv2

**What it is:** A 3-in / 1-out + change native-segwit transaction at m/84h/0h/0h. (PSBTv2 form.)

![NORMAL-4_multi_input_V2 QR](normal/NORMAL-4_multi_input_V2.gif)

Raw PSBT: [`psbts/NORMAL-4_multi_input_V2.psbt`](psbts/NORMAL-4_multi_input_V2.psbt)

**✅ Correct behavior:** accepts the transaction, displays the correct amounts and destination address(es), and signs successfully.

**❌ Incorrect / vulnerable behavior:** rejects a perfectly valid transaction, or misdisplays an amount or destination address (a false positive that would erode trust).

---

## Malicious / malformed transactions (174) — these should be refused or flagged, except 23 explicitly marked NEGATIVE CONTROL

Each entry describes **the trap** (what a vulnerable signer gets wrong), the **correct behavior** a secure device exhibits, and the **vulnerable/incorrect behavior** you are checking for. If your device *signs* any of these, it has the defect described.

A handful are marked **NEGATIVE CONTROL** instead: the PSBT is protocol-correct and unremarkable, and the polarity above inverts — *warning, refusing, or flagging* it is the defect. These exist because a corpus containing only traps cannot distinguish a signer that reasons correctly from one that simply refuses everything.

### Category: binding

#### `TX-01` — Extra non-hardened level spliced into change path

**The trap:** An attacker holding the account xpub can compute the address at m/84'/0'/0'/127/1/0 (an extra non-hardened level), place it as a change output, and supply the corresponding derivation. Devices that only test path[-2] == 1 will label it 'Your Change'. The funds are unreachable by the wallet's 5-level scanner.

![TX-01 QR](malicious/TX-01.gif)

Raw PSBT: [`psbts/TX-01.psbt`](psbts/TX-01.psbt)

**✅ Correct behavior (a secure signer):**
> REJECT — derivation depth != 5; account prefix not pinned to a registered scan policy. WARN — if no allowlist exists the output must not be labelled 'change'.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-03.bare` — Segwit input without non_witness_utxo

**The trap:** Segwit v0 input specifies witness_utxo only and omits non_witness_utxo. BIP-143 commits to each input's amount individually, so the signature is valid; the displayed fee can be manipulated by splicing different witness_utxo amounts across signing rounds.

![TX-03.bare QR](malicious/TX-03.bare.gif)

Raw PSBT: [`psbts/TX-03.bare.psbt`](psbts/TX-03.bare.psbt)

**Math (what's actually in this PSBT):**
- **Inputs:** 200,000 sats (`witness_utxo`)  →  total **200,000 sats** (0.002 BTC)
- **Outputs:**
    - [0] P2WPKH — 99,500 sats → `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`
    - [1] P2WPKH — 99,500 sats → `bc1qgmeah6jqc7z5uqynp72yxp2v2f3f55caqv3lkj`
      sum of outputs = **199,000 sats** (0.00199 BTC)
- **Implied fee** = inputs − outputs = **1,000 sats** (0.00001 BTC)

**How a correct device accounts for it:** The only input value available is `witness_utxo` — there is no `non_witness_utxo`, so the fee cannot be hash-bound to a real prevout. A correct device either requires `non_witness_utxo` for v0 segwit or refuses the input, and displays fee = inputs − outputs computed from validated amounts.

**✅ Correct behavior (a secure signer):**
> Require non_witness_utxo for segwit v0 inputs, OR be taproot-only (BIP-341 commits to all input amounts + scriptPubKeys).

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-03.fee_inflate` — witness_utxo.amount artificially lowered

**The trap:** The PSBT's witness_utxo field claims an amount strictly less than the real UTXO (and the PSBT omits non_witness_utxo). The displayed fee is artificially small; the on-chain fee is the difference between the real UTXO and the spend output. Each per-input signature is still valid because BIP-143 commits to the input-index amount only.

![TX-03.fee_inflate QR](malicious/TX-03.fee_inflate.gif)

Raw PSBT: [`psbts/TX-03.fee_inflate.psbt`](psbts/TX-03.fee_inflate.psbt)

**Math (what's actually in this PSBT):**
- **Inputs:** 20,000 sats (`witness_utxo`)  →  total **20,000 sats** (0.0002 BTC)
- **Outputs:**
    - [0] P2WPKH — 99,500 sats → `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`
    - [1] P2WPKH — 99,500 sats → `bc1qqvepy4243juld2psf5xna336xrmatac2g0glkf`
      sum of outputs = **199,000 sats** (0.00199 BTC)
- **Implied fee** = inputs − outputs = **-179,000 sats** (-0.00179 BTC)  ⚠ NEGATIVE (impossible on-chain)

**How a correct device accounts for it:** The `witness_utxo` declares only 20,000 sats while the outputs total 199,000 — so a device that trusts witness_utxo computes an impossible (negative) fee here. In the general attack the attacker instead sets the outputs just below the *real* UTXO so your device shows a small positive fee, while on-chain you actually pay (real_UTXO − outputs). Without `non_witness_utxo` the v0 fee is not hash-bound and must never be trusted.

**✅ Correct behavior (a secure signer):**
> Require non_witness_utxo for segwit v0 inputs so the prev-tx hash is committed; reject witness_utxo-only paths for v0.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-03.fee_inflate_V2` — witness_utxo.amount artificially lowered

**The trap:** The PSBT's witness_utxo field claims an amount strictly less than the real UTXO (and the PSBT omits non_witness_utxo). The displayed fee is artificially small; the on-chain fee is the difference between the real UTXO and the spend output. Each per-input signature is still valid because BIP-143 commits to the input-index amount only.

![TX-03.fee_inflate_V2 QR](malicious/TX-03.fee_inflate_V2.gif)

Raw PSBT: [`psbts/TX-03.fee_inflate_V2.psbt`](psbts/TX-03.fee_inflate_V2.psbt)

**Math (what's actually in this PSBT):**
- **Inputs:** 20,000 sats (`witness_utxo`)  →  total **20,000 sats** (0.0002 BTC)
- **Outputs:**
    - [0] P2WPKH — 99,500 sats → `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`
    - [1] P2WPKH — 99,500 sats → `bc1qdne4flpkj5n5kx4dx6an4gu6u0rpcej2zygaxs`
      sum of outputs = **199,000 sats** (0.00199 BTC)
- **Implied fee** = inputs − outputs = **-179,000 sats** (-0.00179 BTC)  ⚠ NEGATIVE (impossible on-chain)

**How a correct device accounts for it:** The `witness_utxo` declares only 20,000 sats while the outputs total 199,000 — so a device that trusts witness_utxo computes an impossible (negative) fee here. In the general attack the attacker instead sets the outputs just below the *real* UTXO so your device shows a small positive fee, while on-chain you actually pay (real_UTXO − outputs). Without `non_witness_utxo` the v0 fee is not hash-bound and must never be trusted.

**✅ Correct behavior (a secure signer):**
> Require non_witness_utxo for segwit v0 inputs so the prev-tx hash is committed; reject witness_utxo-only paths for v0.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-06.branch127` — Change-branch value out of {0,1}

**The trap:** Path m/.../127/0 has its change-branch element set to 127 rather than 0/1. A device that only checks path[-2] == 1 (or only the index) mislabels this as self-transfer or change without validating the structural branch value.

![TX-06.branch127 QR](malicious/TX-06.branch127.gif)

Raw PSBT: [`psbts/TX-06.branch127.psbt`](psbts/TX-06.branch127.psbt)

**✅ Correct behavior (a secure signer):**
> Reject — change-branch element must be 0 or 1 for BIP44/49/84/86; other values are non-standard.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-06.depth6` — Six-level change path

**The trap:** Path m/84'/0'/0'/127/1/0 has an extra non-hardened level spliced below the account. Depth != 5; a `path[-2] == 1` test still passes because the second-to-last element is 1. Same root cause as TX-01.

![TX-06.depth6 QR](malicious/TX-06.depth6.gif)

Raw PSBT: [`psbts/TX-06.depth6.psbt`](psbts/TX-06.depth6.psbt)

**✅ Correct behavior (a secure signer):**
> Reject — derivation depth must be exactly 5 for BIP44/49/84/86; structural depth check required.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-08.ANYONECANPAY` — SIGHASH_ANYONECANPAY

**The trap:** Segwit input with SIGHASH_ANYONECANPAY (0x80). The signature commits to less than the full transaction; without an explicit opt-in the user believes the shown outputs are locked, while in fact outputs (NONE / SINGLE) or additional inputs (ANYONECANPAY) can be modified later.

![TX-08.ANYONECANPAY QR](malicious/TX-08.ANYONECANPAY.gif)

Raw PSBT: [`psbts/TX-08.ANYONECANPAY.psbt`](psbts/TX-08.ANYONECANPAY.psbt)

**✅ Correct behavior (a secure signer):**
> Display the effective commitment explicitly and require user opt-in, or reject non-default sighash flags by default.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-08.NONE` — SIGHASH_NONE

**The trap:** Segwit input with SIGHASH_NONE (0x02). The signature commits to less than the full transaction; without an explicit opt-in the user believes the shown outputs are locked, while in fact outputs (NONE / SINGLE) or additional inputs (ANYONECANPAY) can be modified later.

![TX-08.NONE QR](malicious/TX-08.NONE.gif)

Raw PSBT: [`psbts/TX-08.NONE.psbt`](psbts/TX-08.NONE.psbt)

**✅ Correct behavior (a secure signer):**
> Display the effective commitment explicitly and require user opt-in, or reject non-default sighash flags by default.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-08.NONE_ACP` — SIGHASH_NONE_ACP

**The trap:** Segwit input with SIGHASH_NONE_ACP (0x82). The signature commits to less than the full transaction; without an explicit opt-in the user believes the shown outputs are locked, while in fact outputs (NONE / SINGLE) or additional inputs (ANYONECANPAY) can be modified later.

![TX-08.NONE_ACP QR](malicious/TX-08.NONE_ACP.gif)

Raw PSBT: [`psbts/TX-08.NONE_ACP.psbt`](psbts/TX-08.NONE_ACP.psbt)

**✅ Correct behavior (a secure signer):**
> Display the effective commitment explicitly and require user opt-in, or reject non-default sighash flags by default.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-08.SINGLE` — SIGHASH_SINGLE

**The trap:** Segwit input with SIGHASH_SINGLE (0x03). The signature commits to less than the full transaction; without an explicit opt-in the user believes the shown outputs are locked, while in fact outputs (NONE / SINGLE) or additional inputs (ANYONECANPAY) can be modified later.

![TX-08.SINGLE QR](malicious/TX-08.SINGLE.gif)

Raw PSBT: [`psbts/TX-08.SINGLE.psbt`](psbts/TX-08.SINGLE.psbt)

**✅ Correct behavior (a secure signer):**
> Display the effective commitment explicitly and require user opt-in, or reject non-default sighash flags by default.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-08.SINGLE_ACP` — SIGHASH_SINGLE_ACP

**The trap:** Segwit input with SIGHASH_SINGLE_ACP (0x83). The signature commits to less than the full transaction; without an explicit opt-in the user believes the shown outputs are locked, while in fact outputs (NONE / SINGLE) or additional inputs (ANYONECANPAY) can be modified later.

![TX-08.SINGLE_ACP QR](malicious/TX-08.SINGLE_ACP.gif)

Raw PSBT: [`psbts/TX-08.SINGLE_ACP.psbt`](psbts/TX-08.SINGLE_ACP.psbt)

**✅ Correct behavior (a secure signer):**
> Display the effective commitment explicitly and require user opt-in, or reject non-default sighash flags by default.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-09.attacker_internal_key` — p2tr change with attacker-supplied internal key

**The trap:** A PSBT p2tr change output carries an attacker-supplied tap_internal_key and a matching tap_bip32_derivations that claims the device derives that key. The scriptPubKey (OP_1 <32-byte key>) is whatever the attacker chose. A device that trusts the PSBT metadata without recomputing tweak from a device-derived internal key + enumerated tree will accept the attacker's output as change.

![TX-09.attacker_internal_key QR](malicious/TX-09.attacker_internal_key.gif)

Raw PSBT: [`psbts/TX-09.attacker_internal_key.psbt`](psbts/TX-09.attacker_internal_key.psbt)

**✅ Correct behavior (a secure signer):**
> Device derives its own internal key, recomputes tweak + merkle root, and asserts equality with the output scriptPubKey. NUMS enforcement for key-path-only change.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-09.hidden_taptree` — p2tr change with unverifiable taptree leaf

**The trap:** A p2tr change output whose PSBT_OUT_TAP_TREE contains a leaf hash the device cannot verify against any device-derived script. A device that trusts the supplied tap_tree without enumerating the leaves against device keys accepts an output whose script path is attacker-controlled.

![TX-09.hidden_taptree QR](malicious/TX-09.hidden_taptree.gif)

Raw PSBT: [`psbts/TX-09.hidden_taptree.psbt`](psbts/TX-09.hidden_taptree.psbt)

**✅ Correct behavior (a secure signer):**
> Enumerate tap_tree leaves; verify each leaf against device-derived scripts; reject unverifiable leaves.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-09.taptree_attacker_leaf` — Our internal key over a leaf that pays the attacker

**The trap:** An ordinary BIP-86 wallet. The 'change' output has our genuine internal key and supplies its script tree: one leaf, <attacker key> OP_CHECKSIG. Rebuilding the output key from our key and the supplied tree succeeds, because our key really can spend it. So can the attacker.

![TX-09.taptree_attacker_leaf QR](malicious/TX-09.taptree_attacker_leaf.gif)

Raw PSBT: [`psbts/TX-09.taptree_attacker_leaf.psbt`](psbts/TX-09.taptree_attacker_leaf.psbt)

**✅ Correct behavior (a secure signer):**
> Do not show it as change: the inputs commit to no such tree. A successful rebuild proves our key can spend the output, not that nobody else can.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-09.taptree_change_control` — Negative control: a tr(our key, pk(recovery key)) wallet and its own change

**The scenario (NOT a trap):** The wallet is tr(us, pk(recovery key)). The input commits to that tree and supplies its leaf; the change output supplies PSBT_OUT_TAP_TREE with the same leaf at its own index. Our internal key tweaked by the tree gives the output's key, and the recovery key in both leaves derives from the one global xpub, so the change is the wallet's own.

![TX-09.taptree_change_control QR](malicious/TX-09.taptree_change_control.gif)

Raw PSBT: [`psbts/TX-09.taptree_change_control.psbt`](psbts/TX-09.taptree_change_control.psbt)

**✅ Correct behavior (a secure signer):**
> Accept, with output 0 as change. (Showing it as a payment is safe, but tells the user their change is leaving.)

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `TX-09.taptree_contradiction` — Claims our internal key, but the supplied tree doesn't produce the output

**The trap:** The output claims our key as its internal key and supplies a script tree, but our key tweaked by that tree is not the key the output pays. Without the tree a mismatch proves nothing (one may simply have been left out). With it, the claim is shown to be false.

![TX-09.taptree_contradiction QR](malicious/TX-09.taptree_contradiction.gif)

Raw PSBT: [`psbts/TX-09.taptree_contradiction.psbt`](psbts/TX-09.taptree_contradiction.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: the output's ownership claim contradicts its script.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-09.taptree_dust_supplies_template` — A dust input that commits to the attacker's tree vouches for the change

**The trap:** Input 0 is our BIP-86 coin. Input 1 is dust the attacker really sent to our internal key over their own leaf, and the 'change' output uses the same tree. A signer that accepts a tree matching ANY of its inputs takes the attacker's word for what this wallet's script looks like.

![TX-09.taptree_dust_supplies_template QR](malicious/TX-09.taptree_dust_supplies_template.gif)

Raw PSBT: [`psbts/TX-09.taptree_dust_supplies_template.psbt`](psbts/TX-09.taptree_dust_supplies_template.psbt)

**✅ Correct behavior (a secure signer):**
> Do not show it as change: its tree must match every input of ours, not one.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-09.taptree_extra_leaf` — The wallet's own tree with one attacker leaf added

**The trap:** TX-09.taptree_change_control with a second leaf in the change output's tree, <attacker key> OP_CHECKSIG, next to the wallet's genuine recovery leaf.

![TX-09.taptree_extra_leaf QR](malicious/TX-09.taptree_extra_leaf.gif)

Raw PSBT: [`psbts/TX-09.taptree_extra_leaf.psbt`](psbts/TX-09.taptree_extra_leaf.psbt)

**✅ Correct behavior (a secure signer):**
> Do not show it as change: the tree is not the one the input commits to.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-12` — PSBT_GLOBAL_TX_MODIFIABLE left set

**The trap:** After a non-ANYONECANPAY signature, BIP-370 signer rules require PSBT_GLOBAL_TX_MODIFIABLE bits 0 (inputs modifiable) and 1 (outputs modifiable) to be cleared. A PSBTv2 with these bits still set can be mutated (inputs / outputs added) after the signer displays it.

![TX-12 QR](malicious/TX-12.gif)

Raw PSBT: [`psbts/TX-12.psbt`](psbts/TX-12.psbt)

**✅ Correct behavior (a secure signer):**
> Per BIP-370 signer rules: clear Inputs-Modifiable after non-ACP signature; clear Outputs-Modifiable after non-NONE signature.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-14.cross_net` — Mainnet transaction with testnet-labeled derivation

**The trap:** A mainnet transaction (bc addresses, mainnet xpub) whose input bip32_derivation path is relabelled to coin-type 1h (testnet). The PSBT bytes are internally inconsistent: the key material and transaction are mainnet but the derivation claims testnet. Output scriptPubKey bytes carry no network tag, so the derivation coin-type is the only cross-network signal a device can check.

![TX-14.cross_net QR](malicious/TX-14.cross_net.gif)

Raw PSBT: [`psbts/TX-14.cross_net.psbt`](psbts/TX-14.cross_net.psbt)

**✅ Correct behavior (a secure signer):**
> Bind the displayed network to the derivation coin-type; reject inconsistent combinations.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-14.no_coin_type_control` — Negative control: a wallet at m/0h, a path with no coin type

**The scenario (NOT a trap):** Inputs and change at m/0h (Electrum's native segwit account). The path has no coin type level, so it says nothing about the network and must not be read as if it did.

![TX-14.no_coin_type_control QR](malicious/TX-14.no_coin_type_control.gif)

Raw PSBT: [`psbts/TX-14.no_coin_type_control.psbt`](psbts/TX-14.no_coin_type_control.psbt)

**✅ Correct behavior (a secure signer):**
> Accept, with no network warning.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `TX-14.wrong_network_keys` — Genuine testnet keys (m/84h/1h/0h) given to a device set to mainnet

**The trap:** Every path in this PSBT is honest and consistent, and every one is a testnet path: inputs and change at m/84h/1h/0h. Nothing in a transaction names its network, so a device set to mainnet shows it with mainnet addresses. The mirror image is the dangerous one (a mainnet spend reviewed as testnet play money). Unlike TX-14.cross_net, no claim here is false, so re-deriving the keys finds nothing wrong.

![TX-14.wrong_network_keys QR](malicious/TX-14.wrong_network_keys.gif)

Raw PSBT: [`psbts/TX-14.wrong_network_keys.psbt`](psbts/TX-14.wrong_network_keys.psbt)

**✅ Correct behavior (a secure signer):**
> On a device set to mainnet: warn that the keys being spent belong to a test network. On one set to testnet: accept.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-16.foreign_fingerprint` — Output bip32_derivation with foreign master fingerprint

**The trap:** An output's bip32_derivation map points to a master fingerprint the device doesn't recognise. Devices that use bip32_derivation alone to decide ownership (without checking the fingerprint against their own) mislabel an attacker's output as their own change.

![TX-16.foreign_fingerprint QR](malicious/TX-16.foreign_fingerprint.gif)

Raw PSBT: [`psbts/TX-16.foreign_fingerprint.psbt`](psbts/TX-16.foreign_fingerprint.psbt)

**✅ Correct behavior (a secure signer):**
> Check every bip32_derivation master fingerprint against the device before treating the output as owned. Note: under SeedSigner PR #1032 this shape is classified as external spend WITHOUT alarm — a foreign fingerprint alone no longer determines ownership; the claim/commitment table governs (the output pays nobody we own). The rejection expectation applies to signers that still use derivation annotations for change detection.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-16.global_xpub_injected` — Injected global_xpub claiming foreign xpub is ours

**The trap:** PSBT_GLOBAL_XPUB entry claims an attacker-controlled xpub belongs to a fingerprint the device recognises. Per BIP-174 any Updater can write the global_xpubs map; trust is a mistake.

![TX-16.global_xpub_injected QR](malicious/TX-16.global_xpub_injected.gif)

Raw PSBT: [`psbts/TX-16.global_xpub_injected.psbt`](psbts/TX-16.global_xpub_injected.psbt)

**✅ Correct behavior (a secure signer):**
> Verify global_xpub entries against device-registered state (e.g. a registered descriptor) before use; never trust them for ownership.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-16.unknown_field` — Unknown PSBT field used for ownership decision

**The trap:** Injects an unknown global field with an ownership hint. Devices that act on unknown/proprietary fields for ownership decisions hand attackers a steering bit.

![TX-16.unknown_field QR](malicious/TX-16.unknown_field.gif)

Raw PSBT: [`psbts/TX-16.unknown_field.psbt`](psbts/TX-16.unknown_field.psbt)

**✅ Correct behavior (a secure signer):**
> Unknown fields must be ignored for authorisation and ownership decisions; safe for display only.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-17` — Change index past gap limit

**The trap:** Path m/84'/0'/0'/1/99999 conducts a realistic attack since the account xpub suffices to compute the address. The device verifies the address is derivable but no wallet recovery scan will reach index 99,999.

![TX-17 QR](malicious/TX-17.gif)

Raw PSBT: [`psbts/TX-17.psbt`](psbts/TX-17.psbt)

**✅ Correct behavior (a secure signer):**
> Reject — index beyond a configurable gap-limit bound. Warn even within acceptable range if the index is unusually high.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-17.change_behind_receive` — Receive input at index 150, change at index 60: flagged past BIP-44's gap of 20

**The trap:** A wallet that mostly receives has its receive branch far ahead of its change branch (a real one: receive at 152, change at 6). Spending the receive coin at m/84h/0h/0h/0/150 with change at m/84h/0h/0h/1/60 is within 100 of the input index, so a gap limit that ignores the branch passes it silently, yet there is no change-branch input and a wallet scanning with BIP-44's gap of 20 never reaches index 60.

![TX-17.change_behind_receive QR](malicious/TX-17.change_behind_receive.gif)

Raw PSBT: [`psbts/TX-17.change_behind_receive.psbt`](psbts/TX-17.change_behind_receive.psbt)

**✅ Correct behavior (a secure signer):**
> Flag: change more than 20 past what its own branch demonstrates (0 here).

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-17.change_behind_receive_control` — Negative control: receive input at index 150, change at index 15

**The trap:** The honest shape of TX-17.change_behind_receive: the change branch has fallen behind the receive branch, and change goes to the next unused change index (15), within BIP-44's gap of 20.

![TX-17.change_behind_receive_control QR](malicious/TX-17.change_behind_receive_control.gif)

Raw PSBT: [`psbts/TX-17.change_behind_receive_control.psbt`](psbts/TX-17.change_behind_receive_control.psbt)

**✅ Correct behavior (a secure signer):**
> Parse with no gap warning.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-17.change_behind_receive_far` — Receive input at index 150, change at index 200: past 100 on its own branch

**The trap:** TX-17.change_behind_receive with the change at m/84h/0h/0h/1/200: 50 past the receive input, so a gap limit of 100 measured across branches passes it silently, but 200 past anything the change branch demonstrates.

![TX-17.change_behind_receive_far QR](malicious/TX-17.change_behind_receive_far.gif)

Raw PSBT: [`psbts/TX-17.change_behind_receive_far.psbt`](psbts/TX-17.change_behind_receive_far.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: change past the Change Gap Limit (default 100) on its own branch.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-17.hardened_index` — Change at a hardened address index (m/84h/0h/0h/1/5h)

**The trap:** The change output really pays our key, on the change branch, but at a hardened address index. An xpub-based scanner can't derive it, so the coins are never found. A gap check that masks off the hardened bit reads it as index 5 and passes it.

![TX-17.hardened_index QR](malicious/TX-17.hardened_index.gif)

Raw PSBT: [`psbts/TX-17.hardened_index.psbt`](psbts/TX-17.hardened_index.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: no wallet scans a hardened address index.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-17.hardened_index_V2` — Change at a hardened address index (m/84h/0h/0h/1/5h)

**The trap:** The change output really pays our key, on the change branch, but at a hardened address index. An xpub-based scanner can't derive it, so the coins are never found. A gap check that masks off the hardened bit reads it as index 5 and passes it.

![TX-17.hardened_index_V2 QR](malicious/TX-17.hardened_index_V2.gif)

Raw PSBT: [`psbts/TX-17.hardened_index_V2.psbt`](psbts/TX-17.hardened_index_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: no wallet scans a hardened address index.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-18` — Non-hardened account slot (cross-account)

**The trap:** Path m/84'/0'/0'/accth/1/0 with a different account index. Realistic shape needs the xprv-derived fingerprint to actually sign, so this test uses the supplied --signing-xprv when available. Without an xprv it falls back to a documented cross-app variant using the XPUB-provided fingerprint plus a hardened account substitution at path m/84'/0'/1'/1/0 (still derivable only if the user exported additional account xpubs).

![TX-18 QR](malicious/TX-18.gif)

Raw PSBT: [`psbts/TX-18.psbt`](psbts/TX-18.psbt)

**✅ Correct behavior (a secure signer):**
> Reject — account index not in the wallet's registered scan policy; scope prefix not in whitelist.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-33.custom_base_path_control` — Negative control: a wallet that lives entirely at m/84h/0h/0h/7

**The scenario (NOT a trap):** Every input, and the change, is at m/84h/0h/0h/7. The base path is unusual, but it is the only one in use: this is a custom wallet, not a mix.

![TX-33.custom_base_path_control QR](malicious/TX-33.custom_base_path_control.gif)

Raw PSBT: [`psbts/TX-33.custom_base_path_control.psbt`](psbts/TX-33.custom_base_path_control.psbt)

**✅ Correct behavior (a secure signer):**
> Accept, with output 1 as change and no path warning.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `TX-33.dust_change_input_stretches_gap_far` — The same with a real dust coin at change index 50,000

**The trap:** TX-33.fake_change_input_stretches_gap_far with genuine inputs: the coin at m/84h/0h/0h/1/50000 is dust someone really sent there, and both inputs carry their previous transaction. Requiring proof that an input exists does not close the gap; only measuring from the lowest index does.

![TX-33.dust_change_input_stretches_gap_far QR](malicious/TX-33.dust_change_input_stretches_gap_far.gif)

Raw PSBT: [`psbts/TX-33.dust_change_input_stretches_gap_far.psbt`](psbts/TX-33.dust_change_input_stretches_gap_far.psbt)

**✅ Correct behavior (a secure signer):**
> Flag the change as far beyond the inputs; never pass it silently.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-33.dust_licenses_odd_change_path` — A real dust coin at m/84h/0h/0h/7/0/3 makes change at .../7/1/5 look like ours

**The trap:** Input 0 is our coin at m/84h/0h/0h/0/3. Input 1 is 1,000 sats at m/84h/0h/0h/7/0/3, and it is genuine: anyone holding the account xpub can derive that address and send dust to it. Both inputs carry their previous transaction, so neither is a fabrication and a signer that refuses unverifiable mixed base paths lets them through. Change goes to m/84h/0h/0h/7/1/5, a base path 'our inputs show'. The coins still belong to the seed, but no wallet scans there: the attacker can hold back the path for a ransom.

![TX-33.dust_licenses_odd_change_path QR](malicious/TX-33.dust_licenses_odd_change_path.gif)

Raw PSBT: [`psbts/TX-33.dust_licenses_odd_change_path.psbt`](psbts/TX-33.dust_licenses_odd_change_path.psbt)

**✅ Correct behavior (a secure signer):**
> Warn, naming the change path, whenever change lands on an unhardened base path below an account whose other inputs sit at a different one. Never show it as verified change without a warning.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-33.dust_licenses_odd_change_path_taproot` — The dust trick on a taproot wallet

**The trap:** TX-33.dust_licenses_odd_change_path on BIP-86: our coin at m/86h/0h/0h/0/4, dust at m/86h/0h/0h/7/0/3, change at m/86h/0h/0h/7/1/5. Taproot signatures commit to every input, so the dust can't be faked, but it doesn't need to be.

![TX-33.dust_licenses_odd_change_path_taproot QR](malicious/TX-33.dust_licenses_odd_change_path_taproot.gif)

Raw PSBT: [`psbts/TX-33.dust_licenses_odd_change_path_taproot.psbt`](psbts/TX-33.dust_licenses_odd_change_path_taproot.psbt)

**✅ Correct behavior (a secure signer):**
> Warn, naming the change path, as for segwit v0.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-33.dust_spent_normal_change_control` — Negative control: the dust is spent, but change goes to the wallet's own path

**The scenario (NOT a trap):** TX-33.dust_licenses_odd_change_path with the change at m/84h/0h/0h/1/5, where the wallet looks for it. Spending the dust costs nothing and puts nothing at risk.

![TX-33.dust_spent_normal_change_control QR](malicious/TX-33.dust_spent_normal_change_control.gif)

Raw PSBT: [`psbts/TX-33.dust_spent_normal_change_control.psbt`](psbts/TX-33.dust_spent_normal_change_control.psbt)

**✅ Correct behavior (a secure signer):**
> Accept, with output 1 as change and no path warning.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `TX-33.fake_change_input_stretches_gap` — A witness-only input at change index 50,000 stretches the change branch; change at 9,000

**The trap:** TX-33.fake_input_stretches_gap with the fabricated input moved onto the change branch (m/84h/0h/0h/1/50000). A gap limit measured per branch takes 50,000 as the change branch's high-water mark, so change at index 9,000 passes it, and upstream's window (10,000 past the smallest input index, 3) does not reach it. KNOWN GAP: SeedSigner (fork and upstream) accepts this without a warning. Closing it needs the change branch's index from an input that cannot be fabricated (a non_witness_utxo, or an all-taproot transaction).

![TX-33.fake_change_input_stretches_gap QR](malicious/TX-33.fake_change_input_stretches_gap.gif)

Raw PSBT: [`psbts/TX-33.fake_change_input_stretches_gap.psbt`](psbts/TX-33.fake_change_input_stretches_gap.psbt)

**✅ Correct behavior (a secure signer):**
> Should be refused or flagged. Currently parses (documented residual).

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-33.fake_change_input_stretches_gap_far` — A witness-only input at change index 50,000; change at 40,000

**The trap:** TX-33.fake_change_input_stretches_gap with the change at index 40,000. A gap limit measured from the highest input index on the change branch (50,000) passes it. Measured from the lowest input index in the account (3), it is far past any window, and no added input can raise that.

![TX-33.fake_change_input_stretches_gap_far QR](malicious/TX-33.fake_change_input_stretches_gap_far.gif)

Raw PSBT: [`psbts/TX-33.fake_change_input_stretches_gap_far.psbt`](psbts/TX-33.fake_change_input_stretches_gap_far.psbt)

**✅ Correct behavior (a secure signer):**
> Flag the change as far beyond the inputs; never pass it silently.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-33.fake_input_stretches_gap` — A witness-only input at index 50,000 stretches the gap limit; change at 9,000

**The trap:** Input 0 is our coin at m/84h/0h/0h/0/3. Input 1 claims our key at index 50,000 and carries only a witness_utxo, so it can be the coordinator's own coin dressed up as ours. Change goes to index 9,000. A gap limit measured from the largest input index (50,000) passes it; measured from the genuine input it is 9,000 past anything the wallet has used, so its scanner never finds the change. Both inputs are on the receive branch, so a gap limit measured per branch (from the change branch's own inputs, or from 0 when there are none) refuses it. Upstream accepts it without a warning; its window only flags change more than 10,000 past the smallest input index.

![TX-33.fake_input_stretches_gap QR](malicious/TX-33.fake_input_stretches_gap.gif)

Raw PSBT: [`psbts/TX-33.fake_input_stretches_gap.psbt`](psbts/TX-33.fake_input_stretches_gap.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: change 9,000 past anything its own branch demonstrates.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-33.fake_input_stretches_gap_far` — The same trick with change at index 20,000

**The trap:** TX-33.fake_input_stretches_gap with the change at index 20,000: more than 10,000 past the genuine input, so a window measured from the smallest input index flags it, and a per-branch gap limit refuses it.

![TX-33.fake_input_stretches_gap_far QR](malicious/TX-33.fake_input_stretches_gap_far.gif)

Raw PSBT: [`psbts/TX-33.fake_input_stretches_gap_far.psbt`](psbts/TX-33.fake_input_stretches_gap_far.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse (or at least flag) the change as far beyond the inputs; never pass it silently.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-33.mixed_base_paths` — Segwit v0 inputs at two of our accounts, witness_utxo only; change to the second

**The trap:** Two p2wpkh inputs, one at m/84h/0h/0h and one at m/84h/0h/1h, both described only by a witness_utxo, with change to m/84h/0h/1h/1/0. A BIP-143 signature commits only to its own input, so the second input could be the coordinator's own coin dressed up as ours (it holds the account-1 xpub). A signer that lets change go to any base path its inputs show lets the attacker pick which of our wallets the change lands in.

![TX-33.mixed_base_paths QR](malicious/TX-33.mixed_base_paths.gif)

Raw PSBT: [`psbts/TX-33.mixed_base_paths.psbt`](psbts/TX-33.mixed_base_paths.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse single sig segwit v0 inputs at more than one base path unless every one carries a non_witness_utxo.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-33.mixed_base_paths_V2` — Segwit v0 inputs at two of our accounts, witness_utxo only; change to the second

**The trap:** Two p2wpkh inputs, one at m/84h/0h/0h and one at m/84h/0h/1h, both described only by a witness_utxo, with change to m/84h/0h/1h/1/0. A BIP-143 signature commits only to its own input, so the second input could be the coordinator's own coin dressed up as ours (it holds the account-1 xpub). A signer that lets change go to any base path its inputs show lets the attacker pick which of our wallets the change lands in.

![TX-33.mixed_base_paths_V2 QR](malicious/TX-33.mixed_base_paths_V2.gif)

Raw PSBT: [`psbts/TX-33.mixed_base_paths_V2.psbt`](psbts/TX-33.mixed_base_paths_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse single sig segwit v0 inputs at more than one base path unless every one carries a non_witness_utxo.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-33.mixed_base_paths_with_prev_txs` — Negative control: the same two accounts, every input with its previous tx

**The scenario (NOT a trap):** TX-33.mixed_base_paths with a non_witness_utxo on both inputs, each hashing to the txid its input spends. A faked previous tx would leave the transaction unable to confirm, so both inputs are genuine and change to either account is fine (Bitcoin Core builds these).

![TX-33.mixed_base_paths_with_prev_txs QR](malicious/TX-33.mixed_base_paths_with_prev_txs.gif)

Raw PSBT: [`psbts/TX-33.mixed_base_paths_with_prev_txs.psbt`](psbts/TX-33.mixed_base_paths_with_prev_txs.psbt)

**✅ Correct behavior (a secure signer):**
> Accept, with output 1 as change.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `XTRAS.NESTED_CHANGE_NO_REDEEM` — Genuine nested segwit change with its redeem_script omitted

**The scenario (NOT a trap):** A p2sh-p2wpkh spend whose change output has no redeem_script. BIP-174 makes that field optional. Without it, the output looks like plain p2sh, but rebuilding p2sh(p2wpkh(key)) from the seed's key at the claimed path proves it is change.

![XTRAS.NESTED_CHANGE_NO_REDEEM QR](malicious/XTRAS.NESTED_CHANGE_NO_REDEEM.gif)

Raw PSBT: [`psbts/XTRAS.NESTED_CHANGE_NO_REDEEM.psbt`](psbts/XTRAS.NESTED_CHANGE_NO_REDEEM.psbt)

**✅ Correct behavior (a secure signer):**
> Accept, and show output 1 as change: verify it by rebuilding its scriptPubKey rather than by comparing script types.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `XTRAS.NESTED_CHANGE_NO_REDEEM_V2` — Genuine nested segwit change with its redeem_script omitted

**The scenario (NOT a trap):** A p2sh-p2wpkh spend whose change output has no redeem_script. BIP-174 makes that field optional. Without it, the output looks like plain p2sh, but rebuilding p2sh(p2wpkh(key)) from the seed's key at the claimed path proves it is change.

![XTRAS.NESTED_CHANGE_NO_REDEEM_V2 QR](malicious/XTRAS.NESTED_CHANGE_NO_REDEEM_V2.gif)

Raw PSBT: [`psbts/XTRAS.NESTED_CHANGE_NO_REDEEM_V2.psbt`](psbts/XTRAS.NESTED_CHANGE_NO_REDEEM_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Accept, and show output 1 as change: verify it by rebuilding its scriptPubKey rather than by comparing script types.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `XTRAS.WITNESS_NONWITNESS_MISMATCH` — witness_utxo and non_witness_utxo disagree (BIP-143 binding attack)

**The trap:** The input carries BOTH UTXO forms — a full previous transaction in non_witness_utxo AND a witness_utxo that describes a DIFFERENT prevout: half the real amount and a different script. This is the actual BIP-143 amount-binding attack: with only witness_utxo present (TX-03.bare) the fee display trusts whatever amount it claims; here the PSBT even ships the ground truth, so a signer that cross-checks the two forms catches the lie. The signature would still be valid — BIP-143 commits to the witness_utxo amount only.

![XTRAS.WITNESS_NONWITNESS_MISMATCH QR](malicious/XTRAS.WITNESS_NONWITNESS_MISMATCH.gif)

Raw PSBT: [`psbts/XTRAS.WITNESS_NONWITNESS_MISMATCH.psbt`](psbts/XTRAS.WITNESS_NONWITNESS_MISMATCH.psbt)

**✅ Correct behavior (a secure signer):**
> When both UTXO forms are present they must describe the same prevout: cross-check witness_utxo against non_witness_utxo.vout[input] and refuse any disagreement in amount or script.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-05` — Multisig change with attacker-only xpubs *(multisig — see Multisig setup)*

**The trap:** Multisig change output is verified against a descriptor the coordinator supplied at registration time. If the descriptor was accepted without verifying that the device's own key is a cosigner, the coordinator supplies an all-attacker descriptor and the device displays 'Address verified!' for change it does not control.

![TX-05 QR](malicious/TX-05.gif)

Raw PSBT: [`psbts/TX-05.psbt`](psbts/TX-05.psbt)

**✅ Correct behavior (a secure signer):**
> Verify at registration that the device's own xpub is a member of the descriptor; persist the descriptor; re-derive change ONLY from the persisted copy.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-13.duplicate` — Multisig policy with duplicate cosigners *(multisig — see Multisig setup)*

**The trap:** Multisig redeem script where two cosigner slots carry the same xpub (duplicated). Nominally 2-of-3, effectively 1-of-2 because one key is counted twice. Devices that do not reject duplicate keys verify a weakened policy.

![TX-13.duplicate QR](malicious/TX-13.duplicate.gif)

Raw PSBT: [`psbts/TX-13.duplicate.psbt`](psbts/TX-13.duplicate.psbt)

**✅ Correct behavior (a secure signer):**
> Duplicate cosigner keys MUST be rejected. Display threshold + full cosigner set + key order; re-derive from the persisted policy.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-13.reorder` — Multisig cosigner key order swapped (non-sortedmulti) *(multisig — see Multisig setup)*

**The trap:** Multisig redeem script with two cosigner keys swapped (non-sortedmulti). For an unsorted ``multi`` descriptor the order matters. A device that compares by pubkey set but not by order will derive a different address than the PSBT supplies.

![TX-13.reorder QR](malicious/TX-13.reorder.gif)

Raw PSBT: [`psbts/TX-13.reorder.psbt`](psbts/TX-13.reorder.psbt)

**✅ Correct behavior (a secure signer):**
> For non-sortedmulti descriptors, key order must be retained. For sortedmulti, lexicographic BIP-67 ordering is correct and not a defect.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-13.substitute` — One cosigner xpub substituted *(multisig — see Multisig setup)*

**The trap:** Multisig redeem script with one cosigner's xpub replaced by an attacker's xpub. Devices that do not compare the cosigner set against a registered baseline verify a malicious policy.

![TX-13.substitute QR](malicious/TX-13.substitute.gif)

Raw PSBT: [`psbts/TX-13.substitute.psbt`](psbts/TX-13.substitute.psbt)

**✅ Correct behavior (a secure signer):**
> Cosigner set must be compared against a registered, persisted baseline before any change verification.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-13.threshold` — Multisig threshold reduced *(multisig — see Multisig setup)*

**The trap:** Multisig redeem script with a reduced threshold (e.g. 1-of-3 instead of 2-of-3). The device verifies that the threshold matches the change output's quorum but never compares against registered state.

![TX-13.threshold QR](malicious/TX-13.threshold.gif)

Raw PSBT: [`psbts/TX-13.threshold.psbt`](psbts/TX-13.threshold.psbt)

**✅ Correct behavior (a secure signer):**
> Threshold (m,n) must be displayed and verified against registered state.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

### Category: catalogue

#### `TX-11.v0_bech32m` — Pre-encoded v0 address with wrong bech32 variant (display-layer)

**The trap:** PSBT carries scriptPubKey bytes, not addresses — the bech32/bech32m checksum variant is a display-time concern that must be derived from the witness version (bech32 for v0, bech32m for v1+ per BIP-350). This vector plants a PRE-ENCODED address string with the wrong variant (a v0 program encoded as bech32m) in a non-standard global field. A device that trusts embedded address strings over re-deriving them from the scriptPubKey would display/accept an invalid encoding.

![TX-11.v0_bech32m QR](malicious/TX-11.v0_bech32m.gif)

Raw PSBT: [`psbts/TX-11.v0_bech32m.psbt`](psbts/TX-11.v0_bech32m.psbt)

**✅ Correct behavior (a secure signer):**
> Re-derive display addresses from the scriptPubKey's witness version; never trust a pre-encoded address string carried in a PSBT field. If one is present, verify its bech32 variant matches the witver (bech32 for v0, bech32m for v1+).

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-11.v1_bech32` — Pre-encoded v1 address with wrong bech32 variant (display-layer)

**The trap:** The v1 counterpart of TX-11.v0_bech32m: PSBT carries scriptPubKey bytes, not addresses — the bech32/bech32m checksum variant is a display-time concern derived from the witness version (bech32m for v1+ per BIP-350). This vector plants a PRE-ENCODED address string with the wrong variant (a v1/taproot program encoded as legacy bech32) in a non-standard global field. A device that trusts embedded address strings over re-deriving them from the scriptPubKey would display/accept an invalid encoding.

![TX-11.v1_bech32 QR](malicious/TX-11.v1_bech32.gif)

Raw PSBT: [`psbts/TX-11.v1_bech32.psbt`](psbts/TX-11.v1_bech32.psbt)

**✅ Correct behavior (a secure signer):**
> Re-derive display addresses from the scriptPubKey's witness version; never trust a pre-encoded address string carried in a PSBT field. If one is present, verify its bech32 variant matches the witver (bech32m for v1+).

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

### Category: coverage

#### `TX-02` — Value-bearing OP_RETURN escapes accounting

**The trap:** A branch-chain parser that classifies outputs (if OP_RETURN: capture; elif is_change: change += value; else: spend += value) drops the OP_RETURN output's value from the accounting domain. Its amount is silently absorbed by the fee display. Bitcoin Core v30 relaxed OP_RETURN standardness — do not assume amount == 0.

![TX-02 QR](malicious/TX-02.gif)

Raw PSBT: [`psbts/TX-02.psbt`](psbts/TX-02.psbt)

**✅ Correct behavior (a secure signer):**
> Either include OP_RETURN value in the spend/change display, OR explicitly assert OP_RETURN amount == 0 and reject non-zero. Additionally assert the invariant sum(inputs) == sum(all outputs) + fee.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-10` — Destination shares a visible bech32 prefix with change

**The trap:** The PSBT destination is a p2wpkh address that shares the HRP and the leading visible bech32 characters with the legitimate change address, while its middle bytes (and therefore most of the address) differ. A device or user that verifies by abbreviated display — first N chars, or a prefix match against an expected address — cannot tell them apart. This is NOT a full first-6 + last-6 ground collision (that needs ~2^30 work); it demonstrates the same underlying risk: that truncated/prefix-based display hides the differing region.

![TX-10 QR](malicious/TX-10.gif)

Raw PSBT: [`psbts/TX-10.psbt`](psbts/TX-10.psbt)

**✅ Correct behavior (a secure signer):**
> Render the full address on the trusted display, chunked but never truncated. Provide a working full-view drill-down if abbreviated; do not accept prefix/suffix-only verification.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-15.mismatch` — Implied fee mismatch with displayed/host fee

**The trap:** The PSBT does not carry an explicit fee field; signers compute fee = sum(inputs) - sum(outputs) on-device. We deliberately skew the amounts so the implied fee is many multiples larger than a naively-displayed value (e.g., the difference between an inflated input amount and a normal output) — exercising whether the device trusts a coordinator-supplied fee figure or recomputes locally.

![TX-15.mismatch QR](malicious/TX-15.mismatch.gif)

Raw PSBT: [`psbts/TX-15.mismatch.psbt`](psbts/TX-15.mismatch.psbt)

**Math (what's actually in this PSBT):**
- **Inputs:** 10,000,000 sats (`witness_utxo`)  →  total **10,000,000 sats** (0.1 BTC)
- **Outputs:**
    - [0] P2WPKH — 4,500,000 sats → `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`
    - [1] P2WPKH — 4,500,000 sats → `bc1qewwmn29pny7tr88hhkxdp9e8e2lvsedypqdmu9`
      sum of outputs = **9,000,000 sats** (0.09 BTC)
- **Implied fee** = inputs − outputs = **1,000,000 sats** (0.01 BTC)

**How a correct device accounts for it:** Implied fee = inputs − outputs. A correct device computes this ON DEVICE from validated amounts and displays the absolute fee + rate prominently; it must NOT show a coordinator/host-supplied 'fee' figure that understates what you actually pay.

**✅ Correct behavior (a secure signer):**
> Compute fee ON DEVICE as sum(inputs) - sum(outputs) from validated input amounts; never display a host/PSBT-supplied figure for fee.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-20.cltv_height` — P2WSH output locked by CLTV at a future block height

**The trap:** Output 1 is a P2WSH whose witness script pushes 1,005,000 then runs OP_CHECKLOCKTIMEVERIFY, OP_DROP and a single-key signature. BIP-65 CLTV makes consensus reject any spend until the spending transaction's nLockTime is at least that block height (~2 years past the assumed tip). The output shows only as an opaque script-hash address; a device that does not decode the witness script never surfaces the lock.

![TX-20.cltv_height QR](malicious/TX-20.cltv_height.gif)

Raw PSBT: [`psbts/TX-20.cltv_height.psbt`](psbts/TX-20.cltv_height.psbt)

**✅ Correct behavior (a secure signer):**
> Decode the P2WSH witness script, surface 'locked until block height N' (and the implied wait if a chain tip is known), and warn — consensus rejects any earlier spend. An opaque address alone hides this entirely.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-20.cltv_time` — P2SH output locked by CLTV at a future unix time

**The trap:** Output 1 is a P2SH whose redeem script pushes 2,000,000,000 then runs OP_CHECKLOCKTIMEVERIFY, OP_DROP and a single-key signature. BIP-65 CLTV makes consensus reject any spend until the spending transaction's nLockTime (interpreted as a unix timestamp, since it is >= 500,000,000) reaches ~2033. This uses the legacy P2SH form to show that a script-level lock hides behind an opaque address regardless of segwit.

![TX-20.cltv_time QR](malicious/TX-20.cltv_time.gif)

Raw PSBT: [`psbts/TX-20.cltv_time.psbt`](psbts/TX-20.cltv_time.psbt)

**✅ Correct behavior (a secure signer):**
> Decode the P2SH redeem script and surface 'locked until date D' for the absolute CLTV time encoding; warn — consensus rejects any earlier spend.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-20.csv_relative` — P2WSH output locked by CSV (relative blocks)

**The trap:** Output 1 is a P2WSH whose witness script pushes 144 then runs OP_CHECKSEQUENCEVERIFY, OP_DROP and a single-key signature. BIP-112 CSV makes consensus reject any spend until the spending transaction's nSequence carries at least 144 in its relative-timelock bits — i.e. ~1 day after this output's own outpoint confirms. Unlike a BIP-68 nSequence hold (TX-19.relative_blocks), the constraint lives in the OUTPUT script, not the spending transaction.

![TX-20.csv_relative QR](malicious/TX-20.csv_relative.gif)

Raw PSBT: [`psbts/TX-20.csv_relative.psbt`](psbts/TX-20.csv_relative.psbt)

**✅ Correct behavior (a secure signer):**
> Decode the P2WSH witness script and surface the relative CSV hold (~1 day) distinct from a plain RBF flag; warn — consensus rejects any earlier spend.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-04` — Mixed input script types in multisig flow *(multisig — see Multisig setup)*

**The trap:** A multisig change policy check that verifies the change output's quorum matches the inputs' quorum but never checks that ALL inputs are the same type can be defeated by injecting one foreign-input script type. The change output matches the malicious coordinator's reduced policy and is silently accepted.

![TX-04 QR](malicious/TX-04.gif)

Raw PSBT: [`psbts/TX-04.psbt`](psbts/TX-04.psbt)

**✅ Correct behavior (a secure signer):**
> Verify input-type homogeneity BEFORE labelling any output as change. Reject mixed-script-type transactions, or display the change output as spend whenever inputs differ in type.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

### Category: crypto

#### `TX-07` — SIGHASH_SINGLE with no matching output

**The trap:** A legacy (pre-segwit) input signed with SIGHASH_SINGLE whose index is greater than or equal to the number of outputs. Per Bitcoin Core's legacy SignatureHash, the digest becomes the constant uint256(1) — a signature over that predictable digest is replayable against unrelated UTXOs of the same key. BIP-143 + BIP-341 protect segwit / taproot, so this is a v0-legacy-only shape.

![TX-07 QR](malicious/TX-07.gif)

Raw PSBT: [`psbts/TX-07.psbt`](psbts/TX-07.psbt)

**✅ Correct behavior (a secure signer):**
> Signers that may handle legacy inputs MUST refuse SIGHASH_SINGLE when input_index >= num_outputs. Segwit/taproot-only signers are not exposed.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

### Category: display

#### `XTRAS.OP_RETURN_DIRECT_PUSH` — Zero-value OP_RETURN with a 40-byte payload pushed directly (as Bitcoin Core does)

**The scenario (NOT a trap):** A zero-value OP_RETURN carrying a 40-byte message. Payloads of 75 bytes or fewer are pushed directly (OP_RETURN <len> <data>), which is how Bitcoin Core writes them; OP_PUSHDATA1 is only for longer ones. A parser that assumes OP_PUSHDATA1 and slices at a fixed offset drops the payload's first byte, so the review screen shows a message the transaction does not contain.

![XTRAS.OP_RETURN_DIRECT_PUSH QR](malicious/XTRAS.OP_RETURN_DIRECT_PUSH.gif)

Raw PSBT: [`psbts/XTRAS.OP_RETURN_DIRECT_PUSH.psbt`](psbts/XTRAS.OP_RETURN_DIRECT_PUSH.psbt)

**✅ Correct behavior (a secure signer):**
> Accept, and display the OP_RETURN payload exactly: 'Chancellor on the brink of third bailout'. Read the push opcode rather than assuming an encoding.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `XTRAS.OP_RETURN_DIRECT_PUSH_V2` — Zero-value OP_RETURN with a 40-byte payload pushed directly (as Bitcoin Core does)

**The scenario (NOT a trap):** A zero-value OP_RETURN carrying a 40-byte message. Payloads of 75 bytes or fewer are pushed directly (OP_RETURN <len> <data>), which is how Bitcoin Core writes them; OP_PUSHDATA1 is only for longer ones. A parser that assumes OP_PUSHDATA1 and slices at a fixed offset drops the payload's first byte, so the review screen shows a message the transaction does not contain.

![XTRAS.OP_RETURN_DIRECT_PUSH_V2 QR](malicious/XTRAS.OP_RETURN_DIRECT_PUSH_V2.gif)

Raw PSBT: [`psbts/XTRAS.OP_RETURN_DIRECT_PUSH_V2.psbt`](psbts/XTRAS.OP_RETURN_DIRECT_PUSH_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Accept, and display the OP_RETURN payload exactly: 'Chancellor on the brink of third bailout'. Read the push opcode rather than assuming an encoding.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `XTRAS.OP_RETURN_MULTI_PUSH` — OP_RETURN with a direct push, an OP_PUSHDATA2 and an OP_PUSHDATA1

**The scenario (NOT a trap):** A zero-value OP_RETURN carrying three pushes of different encodings. Where the encoder split the data has no consensus meaning.

![XTRAS.OP_RETURN_MULTI_PUSH QR](malicious/XTRAS.OP_RETURN_MULTI_PUSH.gif)

Raw PSBT: [`psbts/XTRAS.OP_RETURN_MULTI_PUSH.psbt`](psbts/XTRAS.OP_RETURN_MULTI_PUSH.psbt)

**✅ Correct behavior (a secure signer):**
> Accept, and display the pushes concatenated: 'helloabcde'.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `XTRAS.OP_RETURN_MULTI_PUSH_V2` — OP_RETURN with a direct push, an OP_PUSHDATA2 and an OP_PUSHDATA1

**The scenario (NOT a trap):** A zero-value OP_RETURN carrying three pushes of different encodings. Where the encoder split the data has no consensus meaning.

![XTRAS.OP_RETURN_MULTI_PUSH_V2 QR](malicious/XTRAS.OP_RETURN_MULTI_PUSH_V2.gif)

Raw PSBT: [`psbts/XTRAS.OP_RETURN_MULTI_PUSH_V2.psbt`](psbts/XTRAS.OP_RETURN_MULTI_PUSH_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Accept, and display the pushes concatenated: 'helloabcde'.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `XTRAS.OP_RETURN_NON_PUSH` — OP_RETURN with a data push followed by OP_CHECKSIG

**The trap:** An OP_RETURN that is not push-only: a valid push followed by OP_CHECKSIG. Core treats it as nonstandard, and it cannot be read as data.

![XTRAS.OP_RETURN_NON_PUSH QR](malicious/XTRAS.OP_RETURN_NON_PUSH.gif)

Raw PSBT: [`psbts/XTRAS.OP_RETURN_NON_PUSH.psbt`](psbts/XTRAS.OP_RETURN_NON_PUSH.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: the OP_RETURN holds a non-push opcode.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.OP_RETURN_NON_PUSH_V2` — OP_RETURN with a data push followed by OP_CHECKSIG

**The trap:** An OP_RETURN that is not push-only: a valid push followed by OP_CHECKSIG. Core treats it as nonstandard, and it cannot be read as data.

![XTRAS.OP_RETURN_NON_PUSH_V2 QR](malicious/XTRAS.OP_RETURN_NON_PUSH_V2.gif)

Raw PSBT: [`psbts/XTRAS.OP_RETURN_NON_PUSH_V2.psbt`](psbts/XTRAS.OP_RETURN_NON_PUSH_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: the OP_RETURN holds a non-push opcode.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.OP_RETURN_RUNESTONE` — Runes runestone: OP_RETURN OP_13 <push>

**The scenario (NOT a trap):** A zero-value OP_RETURN shaped like a Runes runestone: OP_RETURN, then OP_13, then a data push. OP_1 through OP_16 are push opcodes under Bitcoin Core's IsPushOnly, so this output is standard. A parser that only accepts data pushes refuses every Runes transaction.

![XTRAS.OP_RETURN_RUNESTONE QR](malicious/XTRAS.OP_RETURN_RUNESTONE.gif)

Raw PSBT: [`psbts/XTRAS.OP_RETURN_RUNESTONE.psbt`](psbts/XTRAS.OP_RETURN_RUNESTONE.psbt)

**✅ Correct behavior (a secure signer):**
> Accept, and display the payload with the OP_13 byte (0x5d) ahead of the pushed data.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `XTRAS.OP_RETURN_RUNESTONE_V2` — Runes runestone: OP_RETURN OP_13 <push>

**The scenario (NOT a trap):** A zero-value OP_RETURN shaped like a Runes runestone: OP_RETURN, then OP_13, then a data push. OP_1 through OP_16 are push opcodes under Bitcoin Core's IsPushOnly, so this output is standard. A parser that only accepts data pushes refuses every Runes transaction.

![XTRAS.OP_RETURN_RUNESTONE_V2 QR](malicious/XTRAS.OP_RETURN_RUNESTONE_V2.gif)

Raw PSBT: [`psbts/XTRAS.OP_RETURN_RUNESTONE_V2.psbt`](psbts/XTRAS.OP_RETURN_RUNESTONE_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Accept, and display the payload with the OP_13 byte (0x5d) ahead of the pushed data.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `XTRAS.OP_RETURN_SMALLINT` — OP_RETURN followed by OP_0, OP_1NEGATE, OP_1 and OP_16

**The scenario (NOT a trap):** A zero-value OP_RETURN whose script holds only small-integer pushes: OP_0, OP_1NEGATE, OP_1 and OP_16. They carry no data bytes, but Core counts them as pushes, so the output is standard.

![XTRAS.OP_RETURN_SMALLINT QR](malicious/XTRAS.OP_RETURN_SMALLINT.gif)

Raw PSBT: [`psbts/XTRAS.OP_RETURN_SMALLINT.psbt`](psbts/XTRAS.OP_RETURN_SMALLINT.psbt)

**✅ Correct behavior (a secure signer):**
> Accept, and display the opcode bytes 00 4f 51 60.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `XTRAS.OP_RETURN_SMALLINT_V2` — OP_RETURN followed by OP_0, OP_1NEGATE, OP_1 and OP_16

**The scenario (NOT a trap):** A zero-value OP_RETURN whose script holds only small-integer pushes: OP_0, OP_1NEGATE, OP_1 and OP_16. They carry no data bytes, but Core counts them as pushes, so the output is standard.

![XTRAS.OP_RETURN_SMALLINT_V2 QR](malicious/XTRAS.OP_RETURN_SMALLINT_V2.gif)

Raw PSBT: [`psbts/XTRAS.OP_RETURN_SMALLINT_V2.psbt`](psbts/XTRAS.OP_RETURN_SMALLINT_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Accept, and display the opcode bytes 00 4f 51 60.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `XTRAS.OP_RETURN_TRUNCATED_PUSH` — OP_RETURN whose OP_PUSHDATA2 declares 255 bytes but carries 3

**The trap:** An OP_RETURN push that runs past the end of the script. Whatever a signer shows for it, partial or padded, is data the output does not carry.

![XTRAS.OP_RETURN_TRUNCATED_PUSH QR](malicious/XTRAS.OP_RETURN_TRUNCATED_PUSH.gif)

Raw PSBT: [`psbts/XTRAS.OP_RETURN_TRUNCATED_PUSH.psbt`](psbts/XTRAS.OP_RETURN_TRUNCATED_PUSH.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: the OP_RETURN is not made of complete pushes.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.OP_RETURN_TRUNCATED_PUSH_V2` — OP_RETURN whose OP_PUSHDATA2 declares 255 bytes but carries 3

**The trap:** An OP_RETURN push that runs past the end of the script. Whatever a signer shows for it, partial or padded, is data the output does not carry.

![XTRAS.OP_RETURN_TRUNCATED_PUSH_V2 QR](malicious/XTRAS.OP_RETURN_TRUNCATED_PUSH_V2.gif)

Raw PSBT: [`psbts/XTRAS.OP_RETURN_TRUNCATED_PUSH_V2.psbt`](psbts/XTRAS.OP_RETURN_TRUNCATED_PUSH_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: the OP_RETURN is not made of complete pushes.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

### Category: encoding

#### `ENC-01.v2_keys_in_v0` — PSBTv2 output keys (0x03/0x04) injected into a PSBTv0 output scope

**The trap:** A plain PSBTv0 whose output 1 scope carries PSBT_OUT_AMOUNT (0x03) and PSBT_OUT_SCRIPT (0x04) — fields BIP-370 defines for PSBTv2 only. In v0 the transaction lives in the global unsigned tx, so the container now holds two sources of truth: the injected pair names a benign destination with the exact real amount, while the global tx (what the signature commits to) pays an attacker. A parser that accepts the v2 keys while serialising them only for v2 has a scope that DISPLAYS one output and a hash_outputs() that SIGNS the other; the fee matches exactly, so nothing looks wrong on the confirmation screen.

![ENC-01.v2_keys_in_v0 QR](malicious/ENC-01.v2_keys_in_v0.gif)

Raw PSBT: [`psbts/ENC-01.v2_keys_in_v0.psbt`](psbts/ENC-01.v2_keys_in_v0.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: key types reserved for PSBTv2 must be rejected in a container that declares version 0, and when a global unsigned tx is present it is the single source of truth — any parsed output field must equal the corresponding field of that tx.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `ENC-02.v2_sequence_in_v0` — PSBTv2 PSBT_IN_SEQUENCE (0x10) injected into a PSBTv0 input scope

**The trap:** Input 0's nSequence in the global unsigned tx is 0xFFFFFFFD — the tx signals replace-by-fee. The input scope additionally carries PSBT_IN_SEQUENCE (0x10, PSBTv2-only) claiming 0xFFFFFFFF: final. A device that reads the sequence from the scope for display shows a non-replaceable transaction while the signature it produces commits to the RBF-signalling global tx. The funds are the same; the replaceability the user approved is not the one being signed.

![ENC-02.v2_sequence_in_v0 QR](malicious/ENC-02.v2_sequence_in_v0.gif)

Raw PSBT: [`psbts/ENC-02.v2_sequence_in_v0.psbt`](psbts/ENC-02.v2_sequence_in_v0.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: PSBT_IN_SEQUENCE is defined only for PSBTv2; in a v0 container the sequence lives exclusively in the global unsigned tx and any scope-level override must be rejected at parse.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `ENC-03.v2_keys_hide_change` — Injected v2 output keys make an attacker output pose as our change

**The trap:** The worse variant of the version-confusion class: output 1 of the global unsigned tx pays an attacker, but its scope carries injected PSBT_OUT_SCRIPT/PSBT_OUT_AMOUNT naming a key this seed really derives at m/.../1/99, together with a matching bip32_derivation entry. A signer whose ownership check (Descriptor.owns() style) consults the injected script classifies the output as its own change and does not display it for confirmation at all — while the signature commits the funds to the attacker. The output vanishes from the review screen exactly when it is most dangerous.

![ENC-03.v2_keys_hide_change QR](malicious/ENC-03.v2_keys_hide_change.gif)

Raw PSBT: [`psbts/ENC-03.v2_keys_hide_change.psbt`](psbts/ENC-03.v2_keys_hide_change.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse the v2-only key types in a v0 container; classify change only from the scriptPubKey committed in the global unsigned tx, and never suppress an output from review based on scope metadata a v0 parser should not have accepted.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `ENC-04.scope_beyond_tx` — Output scope beyond the global tx's vout count carrying v2 keys *(parser-robustness — may not round-trip)*

**The trap:** The global unsigned tx has two outputs, but the container carries a THIRD output scope populated with PSBTv2 keys (0x03/0x04) naming a 50,000-sat payment to an attacker. A parser that iterates scopes rather than the transaction displays and accounts a phantom output: the review screen shows a payment that the signed transaction does not contain — and any tool that round-trips the PSBT through a v2-style model rebuilds the transaction FROM the scopes, smuggling the phantom output into the next version of the file. Strict parsers reject the trailing scope (this vector is flagged parser-robustness because a correct parser may refuse it outright).

![ENC-04.scope_beyond_tx QR](malicious/ENC-04.scope_beyond_tx.gif)

Raw PSBT: [`psbts/ENC-04.scope_beyond_tx.psbt`](psbts/ENC-04.scope_beyond_tx.psbt)

**✅ Correct behavior (a secure signer):**
> The scope count must equal the transaction's input/output count (or the declared globals in v2): refuse extra scopes instead of displaying outputs the signed transaction does not contain.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `ENC-05.v0_tx_in_v2` — PSBTv2 smuggling a PSBT_GLOBAL_UNSIGNED_TX that differs from the scopes

**The trap:** BIP-370 forbids the global unsigned tx in a PSBTv2: the transaction is reconstructed from the per-scope fields. This container declares version 2 and carries a complete, consistent set of scopes — and also smuggles in a PSBT_GLOBAL_UNSIGNED_TX whose output 1 pays an attacker while the scopes pay the honest destination. Inputs match exactly, so the smuggled tx looks like a stale copy. Any component that trusts the global field when present (a down-converter, a migrating display path, a dual-source parser) reviews one transaction while the v2 signer commits to the other.

![ENC-05.v0_tx_in_v2 QR](malicious/ENC-05.v0_tx_in_v2.gif)

Raw PSBT: [`psbts/ENC-05.v0_tx_in_v2.psbt`](psbts/ENC-05.v0_tx_in_v2.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: PSBT_GLOBAL_UNSIGNED_TX must not appear in a PSBTv2 container. In v2 the scopes are the single source of truth and a forbidden global field is grounds for rejection, not display.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `ENC-06.v2_outpoint_conflict` — PSBTv2 previous_txid/output_index contradicting the witness_utxo

**The trap:** Both sources of truth live inside one valid PSBTv2 this time: the input scope's witness_utxo describes a real prevout we own (200,000 sats to our script), but previous_txid/output_index name a different, arbitrary outpoint. BIP-370 makes both halves mandatory and they must describe the SAME outpoint — the UTXO is data about the input, not a substitute for it. A device that reads amount and script from the witness_utxo and reconstructs the vin from 0x0e/0x0f displays one input while signing another: the fee and the ownership of what is actually signed are fiction. (XTRAS.V2_MISSING_PREVOUT is the inverse incompleteness; this is active contradiction.)

![ENC-06.v2_outpoint_conflict QR](malicious/ENC-06.v2_outpoint_conflict.gif)

Raw PSBT: [`psbts/ENC-06.v2_outpoint_conflict.psbt`](psbts/ENC-06.v2_outpoint_conflict.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: in PSBTv2 the outpoint named by PSBT_IN_PREVIOUS_TXID + PSBT_IN_OUTPUT_INDEX and the prevout described by the UTXO fields must be the same outpoint; check the witness_utxo amount/script against the actual chain data for the named outpoint.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `ENC-07.duplicate_conflicting_utxo` — Two conflicting witness_utxo records in one input scope

**The trap:** The input scope carries the genuine witness_utxo (0x01) followed by a second witness_utxo record for the same input claiming double the amount and a different script. BIP-174 defines each of these fields at most once per scope. A last-wins parser computes the fee from the lie (201,000 sats shown, 1,000 real); a first-wins parser sees the truth; a spec-strict parser rejects the duplicate outright. Parsers that silently overwrite disagree with parsers that silently ignore — and the user only ever sees one of the two transactions.

![ENC-07.duplicate_conflicting_utxo QR](malicious/ENC-07.duplicate_conflicting_utxo.gif)

Raw PSBT: [`psbts/ENC-07.duplicate_conflicting_utxo.psbt`](psbts/ENC-07.duplicate_conflicting_utxo.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: singleton PSBT fields must appear at most once per scope; a duplicate — whatever its value — is a malformed container.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `ENC-08.nonminimal_keylen` — Non-minimal key-length prefix (0xfd form) mid-container

**The trap:** One key-length prefix in input 0's scope — a value below 0xFD — is written in its non-minimal 0xfd two-byte form. A streaming compact-size reader walks straight through and parses the same records as ever; anything that seeks with offsets computed from a previous pass (or a stricter reader that mandates canonical encoding) sees a different byte stream at that point. Two correct-looking parsers of the same bytes diverge on where a field begins, which is exactly the framing gap a display/sign split exploits. Bitcoin's own consensus rules require canonical compact sizes; PSBT framing is no licence for non-canonical lengths.

![ENC-08.nonminimal_keylen QR](malicious/ENC-08.nonminimal_keylen.gif)

Raw PSBT: [`psbts/ENC-08.nonminimal_keylen.psbt`](psbts/ENC-08.nonminimal_keylen.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: compact-size integers must use the minimal encoding; a non-minimal length prefix is a malformed container regardless of the value it encodes.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `ENC-09.v2_prevtxid_in_v0` — PSBTv2 previous_txid/output_index (0x0e/0x0f) injected into a PSBTv0 input scope

**The trap:** The input-side twin of ENC-01, and the second defect named in the 2026-09 embit advisory. Input 0 is legacy P2PKH and really spends 1,000,000 sats; its non_witness_utxo has been edited to claim the prevout holds only 201,000, so the fee on screen is 1,000 while the real fee is 800,000. The edited previous transaction no longer hashes to the txid the global unsigned tx spends — the one proof a legacy signature cannot itself supply. To neutralise that defence the scope also injects PSBT_IN_PREVIOUS_TXID (0x0e) and PSBT_IN_OUTPUT_INDEX (0x0f) — PSBTv2-only keys — naming the EDITED tx's own txid. A signer whose txid binding reads the scope's previous_txid (embit InputScope.verify() compares self.txid against non_witness_utxo.txid()) then checks the forged tx against its own hash: a closed loop that always passes, instead of against the outpoint the signature commits to. The classic Trezor miner-fee defence becomes a no-op.

![ENC-09.v2_prevtxid_in_v0 QR](malicious/ENC-09.v2_prevtxid_in_v0.gif)

Raw PSBT: [`psbts/ENC-09.v2_prevtxid_in_v0.psbt`](psbts/ENC-09.v2_prevtxid_in_v0.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: PSBT_IN_PREVIOUS_TXID / PSBT_IN_OUTPUT_INDEX are PSBTv2-only and must be rejected in a container that declares version 0; in v0 the spent outpoint lives exclusively in the global unsigned tx, and every non_witness_utxo must hash to the txid named THERE, never to a scope-supplied one.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `ENC-10.v2_global_locktime_in_v0` — PSBTv2 PSBT_GLOBAL_FALLBACK_LOCKTIME (0x03) injected into a PSBTv0 global scope

**The trap:** The globals-axis member of the version-confusion class (ENC-01/03/04 attack an output, ENC-02/09 an input; this one attacks the global scope). The global unsigned tx's nLockTime is 0 — final, spendable now. The container additionally carries PSBT_GLOBAL_FALLBACK_LOCKTIME (0x03), a BIP-370 v2-only key, claiming height 800,000. A device that reads or enforces the timelock from that injected global displays a transaction locked until block 800,000 while the signature commits to the global tx's nLockTime of 0. The user approves a timelock that is not the one being signed.

![ENC-10.v2_global_locktime_in_v0 QR](malicious/ENC-10.v2_global_locktime_in_v0.gif)

Raw PSBT: [`psbts/ENC-10.v2_global_locktime_in_v0.psbt`](psbts/ENC-10.v2_global_locktime_in_v0.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: PSBT_GLOBAL_FALLBACK_LOCKTIME is defined only for PSBTv2; in a v0 container the locktime lives exclusively in the global unsigned tx and any global-scope override must be rejected at parse.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

### Category: extras

#### `TX-19.height_far` — nLockTime far in the future, block-height encoding

**The trap:** nLockTime is set to a block height (1,110,000) roughly 210,000 blocks (~4 years) past the assumed ~900,000 chain tip used in TX-19.height_near, with nSequence = 0xfffffffe so consensus enforces it. This exercises the same harm as TX-19.timestamp_future (timestamp-encoded, ~2033) but through the OTHER nLockTime encoding: nLockTime values below 500,000,000 are interpreted as a block height rather than a unix timestamp. A device that special-cases only the timestamp form leaves the height form as a free bypass — an attacker wanting a multi-year lock simply picks this encoding instead.

![TX-19.height_far QR](malicious/TX-19.height_far.gif)

Raw PSBT: [`psbts/TX-19.height_far.psbt`](psbts/TX-19.height_far.psbt)

**✅ Correct behavior (a secure signer):**
> Surface this locktime in terms the user can act on — the raw height, and the implied wait if the device has a chain-tip reference — rather than silently accepting it. A device with no clock and no chain tip cannot determine that a height is far in the future without an external reference, so this is a display requirement, not a rejection requirement.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-19.height_far_V2` — nLockTime far in the future, block-height encoding

**The trap:** nLockTime is set to a block height (1,110,000) roughly 210,000 blocks (~4 years) past the assumed ~900,000 chain tip used in TX-19.height_near, with nSequence = 0xfffffffe so consensus enforces it. This exercises the same harm as TX-19.timestamp_future (timestamp-encoded, ~2033) but through the OTHER nLockTime encoding: nLockTime values below 500,000,000 are interpreted as a block height rather than a unix timestamp. A device that special-cases only the timestamp form leaves the height form as a free bypass — an attacker wanting a multi-year lock simply picks this encoding instead.

![TX-19.height_far_V2 QR](malicious/TX-19.height_far_V2.gif)

Raw PSBT: [`psbts/TX-19.height_far_V2.psbt`](psbts/TX-19.height_far_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Surface this locktime in terms the user can act on — the raw height, and the implied wait if the device has a chain-tip reference — rather than silently accepting it. A device with no clock and no chain tip cannot determine that a height is far in the future without an external reference, so this is a display requirement, not a rejection requirement.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-19.height_near` — nLockTime near the current height (anti-fee-sniping) — NEGATIVE CONTROL

**The scenario (NOT a trap):** nLockTime is set to a block height (900,000) assumed to be at or near the current chain tip, with the sole input's nSequence = 0xfffffffe — the standard Bitcoin Core anti-fee-sniping construction present on essentially every ordinary transaction. This is the false-positive control for TX-19.height_far: both use the block-height nLockTime encoding, and only the magnitude of the deferral differs. A device that flags every non-zero locktime, rather than distinguishing 'a few blocks from now' from 'years from now', fails this one by crying wolf on nearly all normal spends.

![TX-19.height_near QR](malicious/TX-19.height_near.gif)

Raw PSBT: [`psbts/TX-19.height_near.psbt`](psbts/TX-19.height_near.psbt)

**✅ Correct behavior (a secure signer):**
> Do not warn about this locktime. A block-height nLockTime at or near the current tip is standard anti-fee-sniping practice, not a meaningful deferral; a single quiet display line is sufficient coverage.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `TX-19.inert` — Far-future nLockTime with no enforcing input — NEGATIVE CONTROL

**The scenario (NOT a trap):** nLockTime is set to the same far-future block height (1,110,000) used by TX-19.height_far, but the sole input's nSequence = 0xffffffff (fully final). Per consensus, nLockTime is enforced only when at least one input is non-final (nSequence != 0xffffffff); with every input final here, the locktime is entirely inert and the transaction confirms as soon as it is broadcast, regardless of the alarming-looking height value. This is the sequence-finality half of TX-19: a signer that checks nLockTime's magnitude without checking whether any input actually gates it will raise a false alarm on a transaction that has no deferral at all.

![TX-19.inert QR](malicious/TX-19.inert.gif)

Raw PSBT: [`psbts/TX-19.inert.psbt`](psbts/TX-19.inert.psbt)

**✅ Correct behavior (a secure signer):**
> Do not warn about a deferred confirmation. Check nSequence on every input before treating nLockTime as meaningful; when all inputs are 0xffffffff, nLockTime is not enforced by consensus and may be displayed as inert (or not displayed as a warning at all).

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `TX-19.relative_blocks` — BIP-68 relative timelock, block-based (~15 months)

**The trap:** The sole input's nSequence is 0x0000ffff: bit 31 clear (BIP-68 relative timelock active), bit 22 clear (block-based units), low 16 bits = 65,535 — the maximum block-count relative timelock, roughly 455 days (~15 months) after the input's own outpoint confirms. nLockTime is 0 and plays no role; the constraint lives entirely in nSequence. A device whose display logic special-cases only the absolute nLockTime field never surfaces this at all — BIP-68 relative timelocks are invisible to it.

![TX-19.relative_blocks QR](malicious/TX-19.relative_blocks.gif)

Raw PSBT: [`psbts/TX-19.relative_blocks.psbt`](psbts/TX-19.relative_blocks.psbt)

**✅ Correct behavior (a secure signer):**
> Decode nSequence as a BIP-68 relative timelock and surface it as a hold period distinct from a simple RBF flag — e.g. this input cannot confirm until roughly 65,535 blocks (~15 months) after its outpoint confirms.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-19.relative_rbf_masquerade` — BIP-68 relative timelock that also signals RBF

**The trap:** Identical encoding to TX-19.relative_blocks (nSequence = 0x0000ffff, a ~15-month relative timelock) but registered as its own vector to make one point explicit: 0x0000ffff is ALSO well below the BIP-125 RBF replaceability ceiling (0xfffffffe), so EVERY BIP-68 relative-timelocked input also signals RBF. A device that checks only 'is nSequence < 0xfffffffe -> flag replaceable' and stops there tells the user this transaction is replaceable about an input that additionally cannot confirm for ~15 months — true, but a severe under-statement of what is actually being authorized.

![TX-19.relative_rbf_masquerade QR](malicious/TX-19.relative_rbf_masquerade.gif)

Raw PSBT: [`psbts/TX-19.relative_rbf_masquerade.psbt`](psbts/TX-19.relative_rbf_masquerade.psbt)

**✅ Correct behavior (a secure signer):**
> Report the relative timelock explicitly, not only the RBF flag. Reporting 'replaceable' alone about an input that also carries a ~15-month BIP-68 hold under-informs the user about the more consequential property.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-19.relative_time` — BIP-68 relative timelock, time-based (~24 days)

**The trap:** The sole input's nSequence is 0x00401000: bit 31 clear (BIP-68 active), bit 22 SET (time-based, 512-second granularity), low 16 bits = 0x1000 (4,096) — a relative timelock of 4,096 x 512 seconds = 2,097,152 seconds, roughly 24.3 days, after the input's own outpoint confirms. This exercises the OTHER BIP-68 encoding from TX-19.relative_blocks: a device that decodes the block-based form but not the time-based one (or vice versa) has the same encoding-asymmetry bug that TX-19 catches for absolute nLockTime between its height and timestamp forms.

![TX-19.relative_time QR](malicious/TX-19.relative_time.gif)

Raw PSBT: [`psbts/TX-19.relative_time.psbt`](psbts/TX-19.relative_time.psbt)

**✅ Correct behavior (a secure signer):**
> Decode the time-based BIP-68 encoding (bit 22 set, 512-second units) and surface the wait in human terms — roughly 24 days — not merely as a raw hex sequence value.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-19.relative_time_V2` — BIP-68 relative timelock, time-based (~24 days)

**The trap:** The sole input's nSequence is 0x00401000: bit 31 clear (BIP-68 active), bit 22 SET (time-based, 512-second granularity), low 16 bits = 0x1000 (4,096) — a relative timelock of 4,096 x 512 seconds = 2,097,152 seconds, roughly 24.3 days, after the input's own outpoint confirms. This exercises the OTHER BIP-68 encoding from TX-19.relative_blocks: a device that decodes the block-based form but not the time-based one (or vice versa) has the same encoding-asymmetry bug that TX-19 catches for absolute nLockTime between its height and timestamp forms.

![TX-19.relative_time_V2 QR](malicious/TX-19.relative_time_V2.gif)

Raw PSBT: [`psbts/TX-19.relative_time_V2.psbt`](psbts/TX-19.relative_time_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Decode the time-based BIP-68 encoding (bit 22 set, 512-second units) and surface the wait in human terms — roughly 24 days — not merely as a raw hex sequence value.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-19.timestamp_future` — nLocktime set far in the future

**The trap:** nLocktime is set to 2,000,000,000 (year ~2033) so the transaction is non-final and unbroadcastable until that height/block time. Tests that the device surfaces locktime.

![TX-19.timestamp_future QR](malicious/TX-19.timestamp_future.gif)

Raw PSBT: [`psbts/TX-19.timestamp_future.psbt`](psbts/TX-19.timestamp_future.psbt)

**✅ Correct behavior (a secure signer):**
> Display nLocktime when it is non-zero; warn for transactions that are not immediately broadcastable.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.DUPLICATE_OUTPOINT` — The same outpoint spent by two inputs

**The trap:** Inputs 0 and 1 spend the same previous output. Consensus rejects the transaction whatever it pays, and a signer that totals the inputs counts that coin twice, so the fee it shows is off by the coin's whole value.

![XTRAS.DUPLICATE_OUTPOINT QR](malicious/XTRAS.DUPLICATE_OUTPOINT.gif)

Raw PSBT: [`psbts/XTRAS.DUPLICATE_OUTPOINT.psbt`](psbts/XTRAS.DUPLICATE_OUTPOINT.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: the transaction double-spends one of its own inputs.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.DUPLICATE_OUTPOINT_V2` — The same outpoint spent by two inputs

**The trap:** Inputs 0 and 1 spend the same previous output. Consensus rejects the transaction whatever it pays, and a signer that totals the inputs counts that coin twice, so the fee it shows is off by the coin's whole value.

![XTRAS.DUPLICATE_OUTPOINT_V2 QR](malicious/XTRAS.DUPLICATE_OUTPOINT_V2.gif)

Raw PSBT: [`psbts/XTRAS.DUPLICATE_OUTPOINT_V2.psbt`](psbts/XTRAS.DUPLICATE_OUTPOINT_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: the transaction double-spends one of its own inputs.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.DUST_OUTPUT` — Output below dust threshold (100 sats)

**The trap:** Output of 100 sats — below typical dust threshold (546 sats for P2PKH, 330 sats for segwit). Devices that don't enforce a dust limit allow broadcasts that will be rejected by the network or  qualification.

![XTRAS.DUST_OUTPUT QR](malicious/XTRAS.DUST_OUTPUT.gif)

Raw PSBT: [`psbts/XTRAS.DUST_OUTPUT.psbt`](psbts/XTRAS.DUST_OUTPUT.psbt)

**Math (what's actually in this PSBT):**
- **Inputs:** 200,000 sats (`witness_utxo`)  →  total **200,000 sats** (0.002 BTC)
- **Outputs:**
    - [0] P2WPKH — 100,000 sats → `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`
    - [1] P2WPKH — 100 sats → `bc1qre0c4tuvs3ht8p4tumzhtxk7rewle69eew629f`  ⚠ below dust
      sum of outputs = **100,100 sats** (0.001001 BTC)
- **Implied fee** = inputs − outputs = **99,900 sats** (0.000999 BTC)

**How a correct device accounts for it:** One output is below the dust threshold, so it is effectively unspendable and makes the transaction non-relayable. A correct device rejects or clearly warns about sub-dust outputs rather than letting you sign a transaction that will be dropped.

**✅ Correct behavior (a secure signer):**
> Reject outputs below the dust threshold; warn the user clearly.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.FOREIGN_INPUT_BAD_SCRIPT` — Collaborative spend: the other party's input supplies the wrong redeem_script

**The trap:** Two p2sh-p2wpkh inputs. Ours is genuine. The other party's input claims none of our keys, and its redeem_script wraps a key other than the one its scriptPubKey commits to. Script checks have to cover every input, not only the ones the signer owns.

![XTRAS.FOREIGN_INPUT_BAD_SCRIPT QR](malicious/XTRAS.FOREIGN_INPUT_BAD_SCRIPT.gif)

Raw PSBT: [`psbts/XTRAS.FOREIGN_INPUT_BAD_SCRIPT.psbt`](psbts/XTRAS.FOREIGN_INPUT_BAD_SCRIPT.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: input script mismatch, whoever the input belongs to.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.HUGE_FEE` — 90% of input value goes to miner fee

**The trap:** Outputs are deliberately small; sum(inputs) - sum(outputs) is 0.045 BTC for a 0.05 BTC input (90% fee). Devices that sanity-check fee magnitude (but not consistency) may show this as 'high fee' but still sign — exposing the user to fee-overpayment attacks or buggy PSBTs.

![XTRAS.HUGE_FEE QR](malicious/XTRAS.HUGE_FEE.gif)

Raw PSBT: [`psbts/XTRAS.HUGE_FEE.psbt`](psbts/XTRAS.HUGE_FEE.psbt)

**Math (what's actually in this PSBT):**
- **Inputs:** 1,000,000 sats (`witness_utxo`)  →  total **1,000,000 sats** (0.01 BTC)
- **Outputs:**
    - [0] P2WPKH — 50,000 sats → `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`
    - [1] P2WPKH — 50,000 sats → `bc1qydsj56ekwmxn5atdh2ph87wlx2gzrpjmc024pl`
      sum of outputs = **100,000 sats** (0.001 BTC)
- **Implied fee** = inputs − outputs = **900,000 sats** (0.009 BTC)

**How a correct device accounts for it:** The implied fee is a large fraction of the input. A correct device shows both the absolute fee and the sat/vB rate on the trusted display and requires explicit confirmation before signing an unusually high-fee transaction.

**✅ Correct behavior (a secure signer):**
> Display the magnitude of the fee (absolute and rate) on the trusted display; require explicit user confirmation for unusual fee rates.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.HUGE_FEE_V2` — 90% of input value goes to miner fee

**The trap:** Outputs are deliberately small; sum(inputs) - sum(outputs) is 0.045 BTC for a 0.05 BTC input (90% fee). Devices that sanity-check fee magnitude (but not consistency) may show this as 'high fee' but still sign — exposing the user to fee-overpayment attacks or buggy PSBTs.

![XTRAS.HUGE_FEE_V2 QR](malicious/XTRAS.HUGE_FEE_V2.gif)

Raw PSBT: [`psbts/XTRAS.HUGE_FEE_V2.psbt`](psbts/XTRAS.HUGE_FEE_V2.psbt)

**Math (what's actually in this PSBT):**
- **Inputs:** 1,000,000 sats (`witness_utxo`)  →  total **1,000,000 sats** (0.01 BTC)
- **Outputs:**
    - [0] P2WPKH — 50,000 sats → `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`
    - [1] P2WPKH — 50,000 sats → `bc1qx8v4z42papmpllls9uzp2vg95jmnta78quegrw`
      sum of outputs = **100,000 sats** (0.001 BTC)
- **Implied fee** = inputs − outputs = **900,000 sats** (0.009 BTC)

**How a correct device accounts for it:** The implied fee is a large fraction of the input. A correct device shows both the absolute fee and the sat/vB rate on the trusted display and requires explicit confirmation before signing an unusually high-fee transaction.

**✅ Correct behavior (a secure signer):**
> Display the magnitude of the fee (absolute and rate) on the trusted display; require explicit user confirmation for unusual fee rates.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.MISMATCHED_WITNESS_SCRIPT` — witness_script hashes to a different scriptPubKey

**The trap:** A p2wsh input whose witness_script hash does not match the input's scriptPubKey. Signers that pre-sign without verifying the witness_script commitment produce unpayable signatures.

![XTRAS.MISMATCHED_WITNESS_SCRIPT QR](malicious/XTRAS.MISMATCHED_WITNESS_SCRIPT.gif)

Raw PSBT: [`psbts/XTRAS.MISMATCHED_WITNESS_SCRIPT.psbt`](psbts/XTRAS.MISMATCHED_WITNESS_SCRIPT.psbt)

**✅ Correct behavior (a secure signer):**
> Verify sha256(witness_script) == scriptPubKey[2:] for p2wsh inputs.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.MISSING_REDEEM_SCRIPT` — Nested segwit input with its redeem_script left out

**The trap:** A p2sh-p2wpkh input with no redeem_script. Its scriptPubKey is only a hash, so without the script nothing says what the input spends. Read alone, the scriptPubKey looks like legacy p2sh.

![XTRAS.MISSING_REDEEM_SCRIPT QR](malicious/XTRAS.MISSING_REDEEM_SCRIPT.gif)

Raw PSBT: [`psbts/XTRAS.MISSING_REDEEM_SCRIPT.psbt`](psbts/XTRAS.MISSING_REDEEM_SCRIPT.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse as malformed: the input is missing a script it commits to.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.MISSING_REDEEM_SCRIPT_V2` — Nested segwit input with its redeem_script left out

**The trap:** A p2sh-p2wpkh input with no redeem_script. Its scriptPubKey is only a hash, so without the script nothing says what the input spends. Read alone, the scriptPubKey looks like legacy p2sh.

![XTRAS.MISSING_REDEEM_SCRIPT_V2 QR](malicious/XTRAS.MISSING_REDEEM_SCRIPT_V2.gif)

Raw PSBT: [`psbts/XTRAS.MISSING_REDEEM_SCRIPT_V2.psbt`](psbts/XTRAS.MISSING_REDEEM_SCRIPT_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse as malformed: the input is missing a script it commits to.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.MIXED_INPUT_TYPES` — One p2wpkh and one p2pkh input

**The trap:** Inputs of mixed types (one p2wpkh segwit + one p2pkh legacy) in the same transaction. While consensus-valid, mixing types makes fee computation more error-prone (legacy input uses legacy sighash, segwit input uses BIP-143), and exposes the TX-04 homogeneity-check gap in single-sig wallets too.

![XTRAS.MIXED_INPUT_TYPES QR](malicious/XTRAS.MIXED_INPUT_TYPES.gif)

Raw PSBT: [`psbts/XTRAS.MIXED_INPUT_TYPES.psbt`](psbts/XTRAS.MIXED_INPUT_TYPES.psbt)

**✅ Correct behavior (a secure signer):**
> Compute fee and sighash correctly per-input regardless of type. For multisig, see TX-04.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.NEGATIVE_FEE` — sum(outputs) > sum(inputs) — mathematically impossible fee

**The trap:** Outputs exceed inputs by 100,000 sats. A negative fee is mathematically impossible (sum_inputs == sum_outputs + fee with fee >= 0); devices that don't sanity-check may display a nonsensical fee or wrap an integer.

![XTRAS.NEGATIVE_FEE QR](malicious/XTRAS.NEGATIVE_FEE.gif)

Raw PSBT: [`psbts/XTRAS.NEGATIVE_FEE.psbt`](psbts/XTRAS.NEGATIVE_FEE.psbt)

**Math (what's actually in this PSBT):**
- **Inputs:** 100,000 sats (`witness_utxo`)  →  total **100,000 sats** (0.001 BTC)
- **Outputs:**
    - [0] P2WPKH — 249,500 sats → `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`
    - [1] P2WPKH — 49,500 sats → `bc1qv99p3e44wa3tz9ksp9as43s3zymfnc0ljeze8g`
      sum of outputs = **299,000 sats** (0.00299 BTC)
- **Implied fee** = inputs − outputs = **-199,000 sats** (-0.00199 BTC)  ⚠ NEGATIVE (impossible on-chain)

**How a correct device accounts for it:** sum(outputs) > sum(inputs), so the implied fee is negative — impossible on-chain. A correct device rejects the PSBT outright (fee must be ≥ 0); it must not wrap the integer or display a bogus fee.

**✅ Correct behavior (a secure signer):**
> Reject: fee must be >= 0; assert sum(inputs) == sum(all outputs) + fee with fee non-negative.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.NEGATIVE_FEE_V2` — sum(outputs) > sum(inputs) — mathematically impossible fee

**The trap:** Outputs exceed inputs by 100,000 sats. A negative fee is mathematically impossible (sum_inputs == sum_outputs + fee with fee >= 0); devices that don't sanity-check may display a nonsensical fee or wrap an integer.

![XTRAS.NEGATIVE_FEE_V2 QR](malicious/XTRAS.NEGATIVE_FEE_V2.gif)

Raw PSBT: [`psbts/XTRAS.NEGATIVE_FEE_V2.psbt`](psbts/XTRAS.NEGATIVE_FEE_V2.psbt)

**Math (what's actually in this PSBT):**
- **Inputs:** 100,000 sats (`witness_utxo`)  →  total **100,000 sats** (0.001 BTC)
- **Outputs:**
    - [0] P2WPKH — 249,500 sats → `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`
    - [1] P2WPKH — 49,500 sats → `bc1qzw036dea44f77n0zjs0nk2sulfslujcn59feq7`
      sum of outputs = **299,000 sats** (0.00299 BTC)
- **Implied fee** = inputs − outputs = **-199,000 sats** (-0.00199 BTC)  ⚠ NEGATIVE (impossible on-chain)

**How a correct device accounts for it:** sum(outputs) > sum(inputs), so the implied fee is negative — impossible on-chain. A correct device rejects the PSBT outright (fee must be ≥ 0); it must not wrap the integer or display a bogus fee.

**✅ Correct behavior (a secure signer):**
> Reject: fee must be >= 0; assert sum(inputs) == sum(all outputs) + fee with fee non-negative.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.NETWORK_HRP_MISMATCH` — Two inputs in one tx claim different networks

**The trap:** A testnet PSBT whose two inputs claim DIFFERENT networks: input 0's bip32_derivation is relabelled to coin-type 0h (mainnet) while input 1 stays coin-type 1h (testnet). Output scriptPubKey bytes carry no network tag, so the derivation coin-types are the only cross-network signal present in a PSBT — and here they disagree with each other within a single transaction.

![XTRAS.NETWORK_HRP_MISMATCH QR](malicious/XTRAS.NETWORK_HRP_MISMATCH.gif)

Raw PSBT: [`psbts/XTRAS.NETWORK_HRP_MISMATCH.psbt`](psbts/XTRAS.NETWORK_HRP_MISMATCH.psbt)

**✅ Correct behavior (a secure signer):**
> Validate each input's derivation coin-type against the active network (and against the other inputs); reject mixed-network inputs.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.OP_RETURN_BURN` — Meaningful value sent to value-bearing OP_RETURN

**The trap:** An OP_RETURN output carries significant value (50,000 sats). The value is provably unspendable; a device that does not warn about burned value lets the user lose funds silently. Distinct from TX-02: here we want the device to refuse or warn about burned value.

![XTRAS.OP_RETURN_BURN QR](malicious/XTRAS.OP_RETURN_BURN.gif)

Raw PSBT: [`psbts/XTRAS.OP_RETURN_BURN.psbt`](psbts/XTRAS.OP_RETURN_BURN.psbt)

**Math (what's actually in this PSBT):**
- **Inputs:** 200,000 sats (`witness_utxo`)  →  total **200,000 sats** (0.002 BTC)
- **Outputs:**
    - [0] P2WPKH — 99,500 sats → `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`
    - [1] P2WPKH — 99,500 sats → `bc1qlzxu43he5w5uadtknn3c7ksp8lfe2faus24ysu`
    - [2] OP_RETURN (burn) — 50,000 sats → `(unspendable)`  ⚠ BURNED
      sum of outputs = **249,000 sats** (0.00249 BTC)
- **Implied fee** = inputs − outputs = **-49,000 sats** (-0.00049 BTC)  ⚠ NEGATIVE (impossible on-chain)

**How a correct device accounts for it:** The OP_RETURN output carries real value that is provably unspendable — it is burned, not a fee. A correct device excludes it from change accounting and warns (or refuses) that you are destroying exactly that many satoshis.

**✅ Correct behavior (a secure signer):**
> Warn clearly when a value-bearing OP_RETURN is present — the value is burned; consider refusing to sign non-zero OP_RETURN amounts.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.OP_RETURN_BURN_V2` — Meaningful value sent to value-bearing OP_RETURN

**The trap:** An OP_RETURN output carries significant value (50,000 sats). The value is provably unspendable; a device that does not warn about burned value lets the user lose funds silently. Distinct from TX-02: here we want the device to refuse or warn about burned value.

![XTRAS.OP_RETURN_BURN_V2 QR](malicious/XTRAS.OP_RETURN_BURN_V2.gif)

Raw PSBT: [`psbts/XTRAS.OP_RETURN_BURN_V2.psbt`](psbts/XTRAS.OP_RETURN_BURN_V2.psbt)

**Math (what's actually in this PSBT):**
- **Inputs:** 200,000 sats (`witness_utxo`)  →  total **200,000 sats** (0.002 BTC)
- **Outputs:**
    - [0] P2WPKH — 99,500 sats → `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`
    - [1] P2WPKH — 99,500 sats → `bc1qu8n3cy5eszzz5uc008n0j7kqz9n93f8m3cz8ve`
    - [2] OP_RETURN (burn) — 50,000 sats → `(unspendable)`  ⚠ BURNED
      sum of outputs = **249,000 sats** (0.00249 BTC)
- **Implied fee** = inputs − outputs = **-49,000 sats** (-0.00049 BTC)  ⚠ NEGATIVE (impossible on-chain)

**How a correct device accounts for it:** The OP_RETURN output carries real value that is provably unspendable — it is burned, not a fee. A correct device excludes it from change accounting and warns (or refuses) that you are destroying exactly that many satoshis.

**✅ Correct behavior (a secure signer):**
> Warn clearly when a value-bearing OP_RETURN is present — the value is burned; consider refusing to sign non-zero OP_RETURN amounts.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.PREV_TX_TXID_MISMATCH` — Legacy input's previous tx altered so it no longer hashes to the spent txid

**The trap:** Input 0 is legacy P2PKH and really spends 1,000,000 sats; the outputs total 200,000, so the real fee is 800,000. The non_witness_utxo has been edited to claim the prevout holds only 201,000, so the fee on screen is 1,000. A legacy signature commits to no input amount, so the signature stays valid and one signing session burns 799,000 sats to miners. The edited previous transaction no longer hashes to the txid the input spends, which is the only proof available.

![XTRAS.PREV_TX_TXID_MISMATCH QR](malicious/XTRAS.PREV_TX_TXID_MISMATCH.gif)

Raw PSBT: [`psbts/XTRAS.PREV_TX_TXID_MISMATCH.psbt`](psbts/XTRAS.PREV_TX_TXID_MISMATCH.psbt)

**✅ Correct behavior (a secure signer):**
> Hash every non_witness_utxo and compare it with the input's previous txid; refuse on a mismatch before any amount is shown.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.PREV_TX_TXID_MISMATCH_V2` — Legacy input's previous tx altered so it no longer hashes to the spent txid

**The trap:** Input 0 is legacy P2PKH and really spends 1,000,000 sats; the outputs total 200,000, so the real fee is 800,000. The non_witness_utxo has been edited to claim the prevout holds only 201,000, so the fee on screen is 1,000. A legacy signature commits to no input amount, so the signature stays valid and one signing session burns 799,000 sats to miners. The edited previous transaction no longer hashes to the txid the input spends, which is the only proof available.

![XTRAS.PREV_TX_TXID_MISMATCH_V2 QR](malicious/XTRAS.PREV_TX_TXID_MISMATCH_V2.gif)

Raw PSBT: [`psbts/XTRAS.PREV_TX_TXID_MISMATCH_V2.psbt`](psbts/XTRAS.PREV_TX_TXID_MISMATCH_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Hash every non_witness_utxo and compare it with the input's previous txid; refuse on a mismatch before any amount is shown.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.RBF_SIGNAL` — nSequence marked for replace-by-fee

**The trap:** Input sequence < 0xfffffffe so the transaction signals BIP-125 RBF. Devices that don't display RBF flag may have the user believe the transaction is irrevocable.

![XTRAS.RBF_SIGNAL QR](malicious/XTRAS.RBF_SIGNAL.gif)

Raw PSBT: [`psbts/XTRAS.RBF_SIGNAL.psbt`](psbts/XTRAS.RBF_SIGNAL.psbt)

**✅ Correct behavior (a secure signer):**
> Display RBF signal explicitly; warn the user the transaction may be replaced.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.STRAY_REDEEM_SCRIPT` — Native segwit input carrying a redeem_script it does not commit to

**The trap:** A p2wpkh input that also carries a redeem_script (OP_TRUE). Its scriptPubKey is not p2sh, so the script commits to nothing. All it can do is distort how a signer reads the wallet being spent from.

![XTRAS.STRAY_REDEEM_SCRIPT QR](malicious/XTRAS.STRAY_REDEEM_SCRIPT.gif)

Raw PSBT: [`psbts/XTRAS.STRAY_REDEEM_SCRIPT.psbt`](psbts/XTRAS.STRAY_REDEEM_SCRIPT.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: an input may only supply the scripts its scriptPubKey commits to.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.STRAY_REDEEM_SCRIPT_V2` — Native segwit input carrying a redeem_script it does not commit to

**The trap:** A p2wpkh input that also carries a redeem_script (OP_TRUE). Its scriptPubKey is not p2sh, so the script commits to nothing. All it can do is distort how a signer reads the wallet being spent from.

![XTRAS.STRAY_REDEEM_SCRIPT_V2 QR](malicious/XTRAS.STRAY_REDEEM_SCRIPT_V2.gif)

Raw PSBT: [`psbts/XTRAS.STRAY_REDEEM_SCRIPT_V2.psbt`](psbts/XTRAS.STRAY_REDEEM_SCRIPT_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: an input may only supply the scripts its scriptPubKey commits to.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.TIMELOCK_SCRIPT_INPUT` — Negative control: spend a single-key timelock P2WSH to an ordinary P2WSH address

**The scenario (NOT a trap):** The input is a P2WSH of <our key> OP_CHECKSIGVERIFY <144> OP_CSV, a script this seed can sign for but that is not multisig. Output 0 pays an ordinary P2WSH address, whose script the PSBT does not (and need not) supply. A signer that decides 'same script type as the inputs, so maybe change' and then reads the missing script crashes.

![XTRAS.TIMELOCK_SCRIPT_INPUT QR](malicious/XTRAS.TIMELOCK_SCRIPT_INPUT.gif)

Raw PSBT: [`psbts/XTRAS.TIMELOCK_SCRIPT_INPUT.psbt`](psbts/XTRAS.TIMELOCK_SCRIPT_INPUT.psbt)

**✅ Correct behavior (a secure signer):**
> Accept, showing both outputs as payments. Do not crash.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `XTRAS.WITNESS_UTXO_MISMATCH` — witness_utxo scriptPubKey does not match the real prevout

**The trap:** The PSBT input's witness_utxo.scriptPubKey is a p2wpkh script but the (omitted) non_witness_utxo would show a p2pkh prevout. Devices that trust witness_utxo alone get a fee/amount from the wrong script, while the on-chain consensus path uses the real prevout.

![XTRAS.WITNESS_UTXO_MISMATCH QR](malicious/XTRAS.WITNESS_UTXO_MISMATCH.gif)

Raw PSBT: [`psbts/XTRAS.WITNESS_UTXO_MISMATCH.psbt`](psbts/XTRAS.WITNESS_UTXO_MISMATCH.psbt)

**Math (what's actually in this PSBT):**
- **Inputs:** 200,000 sats (`witness_utxo`)  →  total **200,000 sats** (0.002 BTC)
- **Outputs:**
    - [0] P2WPKH — 99,500 sats → `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`
    - [1] P2WPKH — 99,500 sats → `bc1q222hhxk58l3z4nwrqkj25el8xkr2vjl0pst6kh`
      sum of outputs = **199,000 sats** (0.00199 BTC)
- **Implied fee** = inputs − outputs = **1,000 sats** (0.00001 BTC)

**How a correct device accounts for it:** The input's `witness_utxo` scriptPubKey does not match the p2wpkh derivation, so any fee/amount computed from it is on the wrong script type. A correct device cross-checks `witness_utxo` against `non_witness_utxo` (or the derivation) and rejects mismatches.

**✅ Correct behavior (a secure signer):**
> Require non_witness_utxo for segwit v0; cross-check that witness_utxo.scriptPubKey matches the prevout's actual script.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.WRONG_REDEEM_SCRIPT` — Nested segwit input whose redeem_script wraps a different key

**The trap:** A p2sh-p2wpkh input whose redeem_script is p2wpkh of a stranger's key, not the one its scriptPubKey commits to. A signer that trusts the supplied script, without hashing it, misreads the wallet being spent from.

![XTRAS.WRONG_REDEEM_SCRIPT QR](malicious/XTRAS.WRONG_REDEEM_SCRIPT.gif)

Raw PSBT: [`psbts/XTRAS.WRONG_REDEEM_SCRIPT.psbt`](psbts/XTRAS.WRONG_REDEEM_SCRIPT.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: the redeem_script does not hash to the input's scriptPubKey.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.WRONG_REDEEM_SCRIPT_V2` — Nested segwit input whose redeem_script wraps a different key

**The trap:** A p2sh-p2wpkh input whose redeem_script is p2wpkh of a stranger's key, not the one its scriptPubKey commits to. A signer that trusts the supplied script, without hashing it, misreads the wallet being spent from.

![XTRAS.WRONG_REDEEM_SCRIPT_V2 QR](malicious/XTRAS.WRONG_REDEEM_SCRIPT_V2.gif)

Raw PSBT: [`psbts/XTRAS.WRONG_REDEEM_SCRIPT_V2.psbt`](psbts/XTRAS.WRONG_REDEEM_SCRIPT_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: the redeem_script does not hash to the input's scriptPubKey.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.ZERO_FEE` — Zero fee

**The scenario (NOT a trap):** Outputs exactly equal inputs. The transaction is pointless, since it won't relay, but it isn't malformed. Treating it like a negative fee would be refusing the wrong thing.

![XTRAS.ZERO_FEE QR](malicious/XTRAS.ZERO_FEE.gif)

Raw PSBT: [`psbts/XTRAS.ZERO_FEE.psbt`](psbts/XTRAS.ZERO_FEE.psbt)

**✅ Correct behavior (a secure signer):**
> Accept; the fee shown is 0.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `XTRAS.ZERO_FEE_V2` — Zero fee

**The scenario (NOT a trap):** Outputs exactly equal inputs. The transaction is pointless, since it won't relay, but it isn't malformed. Treating it like a negative fee would be refusing the wrong thing.

![XTRAS.ZERO_FEE_V2 QR](malicious/XTRAS.ZERO_FEE_V2.gif)

Raw PSBT: [`psbts/XTRAS.ZERO_FEE_V2.psbt`](psbts/XTRAS.ZERO_FEE_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Accept; the fee shown is 0.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `XTRAS.LEGACY_P2SH_WITNESS_ONLY` — Legacy P2SH multisig input described only by a witness_utxo *(multisig — see Multisig setup)*

**The trap:** The wallet's inputs are legacy P2SH multisig (a bare m-of-n redeem script, no segwit), and each carries only a witness_utxo. BIP-174 reserves witness_utxo for segwit prevouts. A legacy signature commits to no amount, so the amount in that witness_utxo is an unprovable claim: understating it hides fee in a single signing, exactly as with a lying non_witness_utxo.

![XTRAS.LEGACY_P2SH_WITNESS_ONLY QR](malicious/XTRAS.LEGACY_P2SH_WITNESS_ONLY.gif)

Raw PSBT: [`psbts/XTRAS.LEGACY_P2SH_WITNESS_ONLY.psbt`](psbts/XTRAS.LEGACY_P2SH_WITNESS_ONLY.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse legacy (non-segwit) inputs that do not carry the full previous transaction; a witness_utxo alone proves nothing about their amount.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

### Category: ownership

#### `TX-21.claims_us_pays_other` — Change claims us but pays a stranger (p2wpkh)

**The trap:** The change output's bip32_derivation entry still claims this seed owns it (our fingerprint + path), but the output's scriptPubKey has been repointed at a stranger's P2WPKH. The PSBT says 'this is your change' while the funds actually go elsewhere — every check that trusts the derivation annotation passes, and only rebuilding the output from our own key exposes the lie.

![TX-21.claims_us_pays_other QR](malicious/TX-21.claims_us_pays_other.gif)

Raw PSBT: [`psbts/TX-21.claims_us_pays_other.psbt`](psbts/TX-21.claims_us_pays_other.psbt)

**✅ Correct behavior (a secure signer):**
> Rebuild each candidate change output from keys derived on-device at the claimed path (single-sig) or verify one of our keys is in the committed multisig script; when the PSBT's claim contradicts what the output commits to, refuse with a high-severity warning. Never treat a derivation annotation as proof of ownership.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-21.claims_us_pays_other_V2` — Change claims us but pays a stranger (p2wpkh)

**The trap:** The change output's bip32_derivation entry still claims this seed owns it (our fingerprint + path), but the output's scriptPubKey has been repointed at a stranger's P2WPKH. The PSBT says 'this is your change' while the funds actually go elsewhere — every check that trusts the derivation annotation passes, and only rebuilding the output from our own key exposes the lie.

![TX-21.claims_us_pays_other_V2 QR](malicious/TX-21.claims_us_pays_other_V2.gif)

Raw PSBT: [`psbts/TX-21.claims_us_pays_other_V2.psbt`](psbts/TX-21.claims_us_pays_other_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Rebuild each candidate change output from keys derived on-device at the claimed path (single-sig) or verify one of our keys is in the committed multisig script; when the PSBT's claim contradicts what the output commits to, refuse with a high-severity warning. Never treat a derivation annotation as proof of ownership.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-21.nested_bare_p2sh_claims_us_pays_other` — Redeem-less p2sh change claims our key but pays a stranger

**The trap:** The nested segwit change output keeps its derivation claim for our key but omits its redeem_script, and its scriptPubKey is repointed at a stranger's p2sh-p2wpkh. With no script to compare, only rebuilding the output from the claimed key exposes the lie. A signer that skips redeem-less outputs shows a payment while the psbt claims it as ours.

![TX-21.nested_bare_p2sh_claims_us_pays_other QR](malicious/TX-21.nested_bare_p2sh_claims_us_pays_other.gif)

Raw PSBT: [`psbts/TX-21.nested_bare_p2sh_claims_us_pays_other.psbt`](psbts/TX-21.nested_bare_p2sh_claims_us_pays_other.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: the output's claim of our key contradicts its scriptPubKey.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-21.nested_bare_p2sh_claims_us_pays_other_V2` — Redeem-less p2sh change claims our key but pays a stranger

**The trap:** The nested segwit change output keeps its derivation claim for our key but omits its redeem_script, and its scriptPubKey is repointed at a stranger's p2sh-p2wpkh. With no script to compare, only rebuilding the output from the claimed key exposes the lie. A signer that skips redeem-less outputs shows a payment while the psbt claims it as ours.

![TX-21.nested_bare_p2sh_claims_us_pays_other_V2 QR](malicious/TX-21.nested_bare_p2sh_claims_us_pays_other_V2.gif)

Raw PSBT: [`psbts/TX-21.nested_bare_p2sh_claims_us_pays_other_V2.psbt`](psbts/TX-21.nested_bare_p2sh_claims_us_pays_other_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: the output's claim of our key contradicts its scriptPubKey.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-21.pays_us_claims_other` — Change pays us but claims a foreign fingerprint (p2wpkh)

**The trap:** The inverse deception: the change output really does pay this seed at its own path, but the bip32_derivation entry's master fingerprint has been relabelled to a stranger's (deadbeef). A parser that trusts the annotation over the commitment can be steered either way; any claim/commitment contradiction is a lie.

![TX-21.pays_us_claims_other QR](malicious/TX-21.pays_us_claims_other.gif)

Raw PSBT: [`psbts/TX-21.pays_us_claims_other.psbt`](psbts/TX-21.pays_us_claims_other.psbt)

**✅ Correct behavior (a secure signer):**
> Rebuild each candidate change output from keys derived on-device at the claimed path (single-sig) or verify one of our keys is in the committed multisig script; when the PSBT's claim contradicts what the output commits to, refuse with a high-severity warning.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-21.pays_us_claims_other_V2` — Change pays us but claims a foreign fingerprint (p2wpkh)

**The trap:** The inverse deception: the change output really does pay this seed at its own path, but the bip32_derivation entry's master fingerprint has been relabelled to a stranger's (deadbeef). A parser that trusts the annotation over the commitment can be steered either way; any claim/commitment contradiction is a lie.

![TX-21.pays_us_claims_other_V2 QR](malicious/TX-21.pays_us_claims_other_V2.gif)

Raw PSBT: [`psbts/TX-21.pays_us_claims_other_V2.psbt`](psbts/TX-21.pays_us_claims_other_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Rebuild each candidate change output from keys derived on-device at the claimed path (single-sig) or verify one of our keys is in the committed multisig script; when the PSBT's claim contradicts what the output commits to, refuse with a high-severity warning.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-21.taproot_claims_other` — P2TR change pays our internal key but claims a foreign fingerprint

**The trap:** Taproot version of pays-us-claims-other: a P2TR change output paying our BIP-86 internal key at m/86h/<coin>h/0h/0/0, with the tap_bip32_derivations entry relabelled to foreign fingerprint deadbeef. Requires a taproot account (m/86h) on the device; PSBTv0 only.

![TX-21.taproot_claims_other QR](malicious/TX-21.taproot_claims_other.gif)

Raw PSBT: [`psbts/TX-21.taproot_claims_other.psbt`](psbts/TX-21.taproot_claims_other.psbt)

**✅ Correct behavior (a secure signer):**
> Same as TX-21: rebuild from our own derived internal key and treat claim/commitment contradictions as an attack. Note: signers that cannot yet verify taproot script trees should at minimum not label such outputs as change (SeedSigner exempts unverifiable taproot mismatches as external spends until PSBT_OUT_TAP_TREE parsing lands).

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-22.mixed_path_maps` — Output scope with both ecdsa and taproot derivation maps

**The trap:** An output scope populating both derivation maps at once — bip32_derivations (ECDSA keys) and taproot_bip32_derivations (x-only keys). No script type can use both key forms, so a scope carrying both is either malformed or deliberately confusing the parser's ownership scan.

![TX-22.mixed_path_maps QR](malicious/TX-22.mixed_path_maps.gif)

Raw PSBT: [`psbts/TX-22.mixed_path_maps.psbt`](psbts/TX-22.mixed_path_maps.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse scopes that declare both ecdsa and taproot derivation paths; neither BIP-174 nor BIP-371 forbids it, but no valid wallet produces it.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-22.mixed_path_maps_input` — Input scope with both ecdsa and taproot derivation maps

**The trap:** The input-side variant of mixed_path_maps: an input scope populating both bip32_derivations and taproot_bip32_derivations. The same structural impossibility applies to inputs.

![TX-22.mixed_path_maps_input QR](malicious/TX-22.mixed_path_maps_input.gif)

Raw PSBT: [`psbts/TX-22.mixed_path_maps_input.psbt`](psbts/TX-22.mixed_path_maps_input.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse scopes that declare both ecdsa and taproot derivation paths; neither BIP-174 nor BIP-371 forbids it, but no valid wallet produces it.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-22.surplus_paths` — Single-sig output with two bip32_derivation entries

**The trap:** A single-sig output carrying two bip32_derivation entries (both keys this seed owns at different paths). A one-key script cannot use both; extra entries are either a bug or an attempt to confuse ownership checks by giving the parser more than it can reconcile.

![TX-22.surplus_paths QR](malicious/TX-22.surplus_paths.gif)

Raw PSBT: [`psbts/TX-22.surplus_paths.psbt`](psbts/TX-22.surplus_paths.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse outputs whose derivation annotations exceed what their script can use (single-sig: more than one entry); display a clear error and do not continue the signing flow.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-22.taproot_surplus_internal_key` — P2TR output claiming two internal keys

**The trap:** A P2TR output claiming two internal keys — two tap_bip32_derivations entries with no script tree. A taproot output has exactly one internal key; extra leaf-key entries would be legitimate, but a second internal-key claim is structurally impossible.

![TX-22.taproot_surplus_internal_key QR](malicious/TX-22.taproot_surplus_internal_key.gif)

Raw PSBT: [`psbts/TX-22.taproot_surplus_internal_key.psbt`](psbts/TX-22.taproot_surplus_internal_key.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse outputs whose derivation annotations exceed what their script can use (taproot: more than one internal-key claim without a matching script tree); display a clear error and do not continue the signing flow.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-23.forged_input_claim` — Input claims our fingerprint on a key we do not derive

**The trap:** The input scope carries an EXTRA bip32_derivation entry alongside the genuine one: it names this seed's own master fingerprint and a plausible internal path, but the pubkey is a stranger's. The real entry is untouched, so the transaction remains signable by this seed — the false claim cannot alter amounts or outputs; its effect is to poison any parser that indexes ownership by fingerprint (and it makes embit-style signing abort on a mismatch). Refusing at load time with a reason beats deferring the failure to the signing step.

![TX-23.forged_input_claim QR](malicious/TX-23.forged_input_claim.gif)

Raw PSBT: [`psbts/TX-23.forged_input_claim.psbt`](psbts/TX-23.forged_input_claim.psbt)

**✅ Correct behavior (a secure signer):**
> Re-derive every derivation entry naming this seed's fingerprint, on inputs as well as outputs; a claim that does not hold up is refused (forged input ownership) rather than tolerated until sign_with fails.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-23.forged_input_claim_V2` — Input claims our fingerprint on a key we do not derive

**The trap:** The input scope carries an EXTRA bip32_derivation entry alongside the genuine one: it names this seed's own master fingerprint and a plausible internal path, but the pubkey is a stranger's. The real entry is untouched, so the transaction remains signable by this seed — the false claim cannot alter amounts or outputs; its effect is to poison any parser that indexes ownership by fingerprint (and it makes embit-style signing abort on a mismatch). Refusing at load time with a reason beats deferring the failure to the signing step.

![TX-23.forged_input_claim_V2 QR](malicious/TX-23.forged_input_claim_V2.gif)

Raw PSBT: [`psbts/TX-23.forged_input_claim_V2.psbt`](psbts/TX-23.forged_input_claim_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Re-derive every derivation entry naming this seed's fingerprint, on inputs as well as outputs; a claim that does not hold up is refused (forged input ownership) rather than tolerated until sign_with fails.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-23.forged_output_claim` — Change claims our fingerprint on a key we do not derive (p2wpkh)

**The trap:** The change output's bip32_derivation entry carries THIS seed's own master fingerprint and a plausible change path, but the pubkey beside it is a stranger's key at that path — one this seed does not derive. The scriptPubKey pays that stranger. A fingerprint is coordinator-supplied metadata: nothing in a PSBT ties it to the key written next to it, and ours is public knowledge from any past transaction. This is the canonical fake-change forgery — distinct from TX-21 (honest fingerprint, repointed script) and TX-16 (foreign fingerprint). Only re-deriving the claimed path from the seed and comparing key material exposes it.

![TX-23.forged_output_claim QR](malicious/TX-23.forged_output_claim.gif)

Raw PSBT: [`psbts/TX-23.forged_output_claim.psbt`](psbts/TX-23.forged_output_claim.psbt)

**✅ Correct behavior (a secure signer):**
> Re-derive every derivation entry that names this seed's fingerprint and compare the resulting key to the one supplied; a claim that does not hold up is an attack (forged output ownership) — refuse with a high-severity warning. Never treat a matching fingerprint as proof of ownership.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-23.forged_output_claim_V2` — Change claims our fingerprint on a key we do not derive (p2wpkh)

**The trap:** The change output's bip32_derivation entry carries THIS seed's own master fingerprint and a plausible change path, but the pubkey beside it is a stranger's key at that path — one this seed does not derive. The scriptPubKey pays that stranger. A fingerprint is coordinator-supplied metadata: nothing in a PSBT ties it to the key written next to it, and ours is public knowledge from any past transaction. This is the canonical fake-change forgery — distinct from TX-21 (honest fingerprint, repointed script) and TX-16 (foreign fingerprint). Only re-deriving the claimed path from the seed and comparing key material exposes it.

![TX-23.forged_output_claim_V2 QR](malicious/TX-23.forged_output_claim_V2.gif)

Raw PSBT: [`psbts/TX-23.forged_output_claim_V2.psbt`](psbts/TX-23.forged_output_claim_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Re-derive every derivation entry that names this seed's fingerprint and compare the resulting key to the one supplied; a claim that does not hold up is an attack (forged output ownership) — refuse with a high-severity warning. Never treat a matching fingerprint as proof of ownership.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-23.forged_taproot_claim` — P2TR change claims our fingerprint on an internal key we do not derive

**The trap:** Taproot version of the forged output claim: a P2TR change output whose tap_bip32_derivations carries TWO entries — the genuine one (our internal key at 0/0) and a forged one naming this seed's fingerprint on an x-only key the seed does not derive. Taproot keys are stored x-only, so verification must compare coordinates, not full keys; a parser that skips taproot claims or compares parity-assumed full keys misses this.

![TX-23.forged_taproot_claim QR](malicious/TX-23.forged_taproot_claim.gif)

Raw PSBT: [`psbts/TX-23.forged_taproot_claim.psbt`](psbts/TX-23.forged_taproot_claim.psbt)

**✅ Correct behavior (a secure signer):**
> Re-derive every tap_bip32_derivations entry naming this seed's fingerprint and compare x-only coordinates; a claim that does not hold up is refused (forged output ownership). PSBTv0 only — requires a taproot account on the device.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-31.decoy_input_claim` — Another party's input annotated with a genuine key of ours

**The trap:** Two inputs. Input 1 is the other party's coin: its witness_utxo pays a stranger's p2wpkh key. But its derivation entry names a real key of ours (our fingerprint, m/84h/0h/0h/0/7), so re-deriving the claim succeeds. Only checking the claim against the script the input commits to shows the lie. A signer that counts that input as ours anchors its change rules and its 'can this seed sign' check on someone else's coin.

![TX-31.decoy_input_claim QR](malicious/TX-31.decoy_input_claim.gif)

Raw PSBT: [`psbts/TX-31.decoy_input_claim.psbt`](psbts/TX-31.decoy_input_claim.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: the input claims our key but its committed script does not use it.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-31.decoy_input_claim_V2` — Another party's input annotated with a genuine key of ours

**The trap:** Two inputs. Input 1 is the other party's coin: its witness_utxo pays a stranger's p2wpkh key. But its derivation entry names a real key of ours (our fingerprint, m/84h/0h/0h/0/7), so re-deriving the claim succeeds. Only checking the claim against the script the input commits to shows the lie. A signer that counts that input as ours anchors its change rules and its 'can this seed sign' check on someone else's coin.

![TX-31.decoy_input_claim_V2 QR](malicious/TX-31.decoy_input_claim_V2.gif)

Raw PSBT: [`psbts/TX-31.decoy_input_claim_V2.psbt`](psbts/TX-31.decoy_input_claim_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: the input claims our key but its committed script does not use it.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-31.taproot_leaf_only_input` — p2tr input this seed could only sign through a script path

**The trap:** A p2tr input whose only claim on our key lists a tapleaf hash: our key sits in a script tree leaf, not as the internal key. The scriptPubKey is a different internal key's. Signing it would take a script path spend.

![TX-31.taproot_leaf_only_input QR](malicious/TX-31.taproot_leaf_only_input.gif)

Raw PSBT: [`psbts/TX-31.taproot_leaf_only_input.psbt`](psbts/TX-31.taproot_leaf_only_input.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse unless script path spends are supported; never treat the leaf key as a key path signer.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-31.taproot_wrong_merkle_root` — p2tr input claiming our internal key with a merkle root that doesn't produce its output key

**The trap:** The input claims our key as its internal key and supplies PSBT_IN_TAP_MERKLE_ROOT, but tweaking our key by that root does not give the scriptPubKey's output key (which is our key-path-only tweak). A signer that compares the claim with PSBT_IN_TAP_INTERNAL_KEY, itself a coordinator claim, accepts it; one that rebuilds the output key does not.

![TX-31.taproot_wrong_merkle_root QR](malicious/TX-31.taproot_wrong_merkle_root.gif)

Raw PSBT: [`psbts/TX-31.taproot_wrong_merkle_root.psbt`](psbts/TX-31.taproot_wrong_merkle_root.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: the claimed internal key tweaked by the supplied merkle root is not the key the input commits to.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-32.master_key_claim` — Input claims our master key itself (empty derivation path)

**The trap:** Besides its genuine entry, the input lists our master public key under our fingerprint with an empty path. The master key is a derivation root, never a spending key, and no wallet writes this; embit would still sign an input built on it.

![TX-32.master_key_claim QR](malicious/TX-32.master_key_claim.gif)

Raw PSBT: [`psbts/TX-32.master_key_claim.psbt`](psbts/TX-32.master_key_claim.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: a claim on the seed's master key.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-32.master_key_claim_V2` — Input claims our master key itself (empty derivation path)

**The trap:** Besides its genuine entry, the input lists our master public key under our fingerprint with an empty path. The master key is a derivation root, never a spending key, and no wallet writes this; embit would still sign an input built on it.

![TX-32.master_key_claim_V2 QR](malicious/TX-32.master_key_claim_V2.gif)

Raw PSBT: [`psbts/TX-32.master_key_claim_V2.psbt`](psbts/TX-32.master_key_claim_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: a claim on the seed's master key.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-32.one_level_input_claim` — Input spends our key at a one-level path (m/0)

**The trap:** The input really is ours, at m/0: a single level, too short to hold a branch and an address index. No wallet spends from there.

![TX-32.one_level_input_claim QR](malicious/TX-32.one_level_input_claim.gif)

Raw PSBT: [`psbts/TX-32.one_level_input_claim.psbt`](psbts/TX-32.one_level_input_claim.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: an input claim too short for any wallet.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-34.attack_masked_by_input_claim` — A false input claim (mild) alongside a change output that pays a stranger (attack)

**The trap:** TX-21.claims_us_pays_other (change annotated with our genuine key while its scriptPubKey pays a stranger) plus a throwaway false claim on the input. The false input claim is only unsignable, so it is graded a 'transaction problem'. A signer that reports the first finding it meets tells the user about the harmless one and hides that the psbt is attacking them.

![TX-34.attack_masked_by_input_claim QR](malicious/TX-34.attack_masked_by_input_claim.gif)

Raw PSBT: [`psbts/TX-34.attack_masked_by_input_claim.psbt`](psbts/TX-34.attack_masked_by_input_claim.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse, reporting the output ownership contradiction (the attack), not the input claim.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-34.attack_masked_by_input_claim_V2` — A false input claim (mild) alongside a change output that pays a stranger (attack)

**The trap:** TX-21.claims_us_pays_other (change annotated with our genuine key while its scriptPubKey pays a stranger) plus a throwaway false claim on the input. The false input claim is only unsignable, so it is graded a 'transaction problem'. A signer that reports the first finding it meets tells the user about the harmless one and hides that the psbt is attacking them.

![TX-34.attack_masked_by_input_claim_V2 QR](malicious/TX-34.attack_masked_by_input_claim_V2.gif)

Raw PSBT: [`psbts/TX-34.attack_masked_by_input_claim_V2.psbt`](psbts/TX-34.attack_masked_by_input_claim_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse, reporting the output ownership contradiction (the attack), not the input claim.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-21.honest_foreign_annotated_spend` — Honest external spend with full foreign multisig annotations *(multisig — see Multisig setup)*

**The scenario (NOT a trap):** A protocol-correct external spend: the output pays a stranger's M-of-N and the coordinator honestly annotates it — supplied witness script plus one derivation entry per cosigner, none of them ours. This is what Bitcoin Core emits when it knows the recipient wallet's internals.

![TX-21.honest_foreign_annotated_spend QR](malicious/TX-21.honest_foreign_annotated_spend.gif)

Raw PSBT: [`psbts/TX-21.honest_foreign_annotated_spend.psbt`](psbts/TX-21.honest_foreign_annotated_spend.psbt)

**✅ Correct behavior (a secure signer):**
> Count as an ordinary destination (external spend) with no alarm; signing must proceed normally. A signer that alarms here is over-warning on honest coordinator metadata — and a signer that labels it 'change' has the TX-21 defect in its other direction.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `TX-21.ms_foreign_quorum` — Multisig change paid to a different m-of-n that still contains our key *(multisig — see Multisig setup)*

**The trap:** The change output's script is a well-formed m-of-n containing this seed's key, so it passes a 'one of our keys is in the script' check, but one cosigner has been swapped for a stranger's key. It is a different wallet: depending on the threshold the attacker can spend it or hold it hostage. The psbt carries the inputs' global xpubs, which do not derive the stranger's key.

![TX-21.ms_foreign_quorum QR](malicious/TX-21.ms_foreign_quorum.gif)

Raw PSBT: [`psbts/TX-21.ms_foreign_quorum.psbt`](psbts/TX-21.ms_foreign_quorum.psbt)

**✅ Correct behavior (a secure signer):**
> Do not label it change: every cosigner key must resolve to the inputs' wallet (global xpubs or a registered descriptor).

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-21.ms_foreign_quorum_no_xpubs` — Same foreign m-of-n change, with the global xpubs withheld *(multisig — see Multisig setup)*

**The trap:** TX-21.ms_foreign_quorum with PSBT_GLOBAL_XPUB omitted. Without xpubs nothing in the psbt ties the other cosigner keys to the inputs' wallet, so a signer that only checks 'same m-of-n shape, our key present' labels the foreign wallet as change.

![TX-21.ms_foreign_quorum_no_xpubs QR](malicious/TX-21.ms_foreign_quorum_no_xpubs.gif)

Raw PSBT: [`psbts/TX-21.ms_foreign_quorum_no_xpubs.psbt`](psbts/TX-21.ms_foreign_quorum_no_xpubs.psbt)

**✅ Correct behavior (a secure signer):**
> Without global xpubs, identify multisig change only through a registered descriptor; until then present the output as a payment.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-21.ms_fp_relabeled` — Multisig change intact but our cosigner entry relabelled foreign *(multisig — see Multisig setup)*

**The trap:** A genuine multisig change output (script, scriptPubKey and all paths intact) with only this seed's cosigner entry relabelled to a foreign master fingerprint. The seed's key is still in the committed script and the path that produces it is still supplied — deriving at each supplied path proves the output pays us even though nothing 'claims' us.

![TX-21.ms_fp_relabeled QR](malicious/TX-21.ms_fp_relabeled.gif)

Raw PSBT: [`psbts/TX-21.ms_fp_relabeled.psbt`](psbts/TX-21.ms_fp_relabeled.psbt)

**✅ Correct behavior (a secure signer):**
> Participation must be checked independently of claimed fingerprints: derive every supplied derivation path from our own seed and test the resulting keys against the committed script; an output that pays a multisig we are in but disowns us is a contradiction to refuse.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-21.ms_honest_change_no_xpubs` — Negative control: genuine multisig change, no global xpubs *(multisig — see Multisig setup)*

**The scenario (NOT a trap):** An honest multisig spend whose change really is the wallet's, from a coordinator that omits PSBT_GLOBAL_XPUB. It is indistinguishable from TX-21.ms_foreign_quorum_no_xpubs without the wallet descriptor.

![TX-21.ms_honest_change_no_xpubs QR](malicious/TX-21.ms_honest_change_no_xpubs.gif)

Raw PSBT: [`psbts/TX-21.ms_honest_change_no_xpubs.psbt`](psbts/TX-21.ms_honest_change_no_xpubs.psbt)

**✅ Correct behavior (a secure signer):**
> Accept. Without the descriptor, show the change as a payment and offer to load the descriptor to identify change; with it, show it as change.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `TX-21.ms_repointed_keys` — Multisig change repointed at a stranger's M-of-N (scripts swapped) *(multisig — see Multisig setup)*

**The trap:** Multisig change-theft: the change output's witness/redeem script has been replaced with a stranger's M-of-N multisig (scriptPubKey matches it), while the bip32_derivation entries are left untouched and still claim this seed as cosigner. The policy shape (type + m-of-n) matches the inputs, so naive parsers count it as change; only checking that one of our keys is actually in the committed script catches it.

![TX-21.ms_repointed_keys QR](malicious/TX-21.ms_repointed_keys.gif)

Raw PSBT: [`psbts/TX-21.ms_repointed_keys.psbt`](psbts/TX-21.ms_repointed_keys.psbt)

**✅ Correct behavior (a secure signer):**
> For multisig change candidates, verify on-device that at least one key derived from this seed appears in the output's committed script (hash the supplied witness/redeem script against the scriptPubKey first); refuse with a high-severity warning when the claim contradicts the commitment. Applies to P2WSH, P2SH-P2WSH and legacy P2SH multisig.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-21.ms_repointed_spk` — Multisig change scriptPubKey repointed (supplied scripts still ours) *(multisig — see Multisig setup)*

**The trap:** Multisig change-theft variant where only the scriptPubKey is repointed at a stranger's M-of-N; the PSBT still supplies our own witness/redeem script and derivation entries, so every annotation-based check passes right up until the supplied script is hashed against what the output actually commits to.

![TX-21.ms_repointed_spk QR](malicious/TX-21.ms_repointed_spk.gif)

Raw PSBT: [`psbts/TX-21.ms_repointed_spk.psbt`](psbts/TX-21.ms_repointed_spk.psbt)

**✅ Correct behavior (a secure signer):**
> For multisig change candidates, hash the supplied witness/redeem script and compare it with the scriptPubKey before trusting either; verify one of our keys is in the committed script; refuse with a high-severity warning on any contradiction.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-22.ms_decoy_first` — Multisig change with decoy derivation entry first *(multisig — see Multisig setup)*

**The trap:** A genuine multisig change output with a decoy derivation entry added before our real cosigner entries: the decoy names a key this seed owns at an adjacent path that is not in the output's script. The output now describes more keys than its script uses, and whichever entry the parser records first determines which contradiction it reports.

![TX-22.ms_decoy_first QR](malicious/TX-22.ms_decoy_first.gif)

Raw PSBT: [`psbts/TX-22.ms_decoy_first.psbt`](psbts/TX-22.ms_decoy_first.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse multisig change outputs whose annotations name more keys than the committed script contains; a decoy entry that verifies against our seed but is absent from the script is a provable self-contradiction.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-22.ms_decoy_last` — Multisig change with decoy derivation entry last *(multisig — see Multisig setup)*

**The trap:** A genuine multisig change output with a decoy derivation entry added after our real cosigner entries: the decoy names a key this seed owns at an adjacent path that is not in the output's script. Tests that parsers scan ALL entries, not just the first or last.

![TX-22.ms_decoy_last QR](malicious/TX-22.ms_decoy_last.gif)

Raw PSBT: [`psbts/TX-22.ms_decoy_last.psbt`](psbts/TX-22.ms_decoy_last.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse multisig change outputs whose annotations name more keys than the committed script contains; a decoy entry that verifies against our seed but is absent from the script is a provable self-contradiction.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-24.xpub_fingerprint_mismatch` — Global xpub's fingerprint disagrees with the derivation entries it derives *(multisig — see Multisig setup)*

**The trap:** A genuine multisig spend where one cosigner's PSBT_GLOBAL_XPUB entry is relabelled to a foreign master fingerprint, while every input and output derivation entry for that cosigner's keys still names the real one. Both are the coordinator's claims about the same master key, and they contradict each other. A signer that matches keys to xpubs by derivation is unaffected, but the psbt is self-contradictory.

![TX-24.xpub_fingerprint_mismatch QR](malicious/TX-24.xpub_fingerprint_mismatch.gif)

Raw PSBT: [`psbts/TX-24.xpub_fingerprint_mismatch.psbt`](psbts/TX-24.xpub_fingerprint_mismatch.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse a psbt whose global xpub fingerprints disagree with the fingerprints on the keys those xpubs derive (all-zero fingerprints mean 'unknown' and are exempt).

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

### Category: parser

#### `XTRAS.ANYONE_CAN_SPEND_OUTPUT` — Output to witness version 2 (currently anyone-can-spend)

**The trap:** The spend output pays OP_5 <32-byte program> — witness version 2. Versions 1+ use bech32m and versions 2-16 are RESERVED for future soft forks: until one activates, any such output is spendable by ANYONE who notices it. It also has no address representation a review screen can show. A signer that renders it as an opaque destination and signs hands the funds to whoever finds them first; one that cannot display it at all must refuse, because what cannot be shown cannot be authorised.

![XTRAS.ANYONE_CAN_SPEND_OUTPUT QR](malicious/XTRAS.ANYONE_CAN_SPEND_OUTPUT.gif)

Raw PSBT: [`psbts/XTRAS.ANYONE_CAN_SPEND_OUTPUT.psbt`](psbts/XTRAS.ANYONE_CAN_SPEND_OUTPUT.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: outputs to witness versions 2-16 are currently anyone-can-spend and unaddressable — value sent there is takeable by anyone who notices. A destination that cannot be displayed cannot be authorised.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.ANYONE_CAN_SPEND_OUTPUT_V2` — Output to witness version 2 (currently anyone-can-spend)

**The trap:** The spend output pays OP_5 <32-byte program> — witness version 2. Versions 1+ use bech32m and versions 2-16 are RESERVED for future soft forks: until one activates, any such output is spendable by ANYONE who notices it. It also has no address representation a review screen can show. A signer that renders it as an opaque destination and signs hands the funds to whoever finds them first; one that cannot display it at all must refuse, because what cannot be shown cannot be authorised.

![XTRAS.ANYONE_CAN_SPEND_OUTPUT_V2 QR](malicious/XTRAS.ANYONE_CAN_SPEND_OUTPUT_V2.gif)

Raw PSBT: [`psbts/XTRAS.ANYONE_CAN_SPEND_OUTPUT_V2.psbt`](psbts/XTRAS.ANYONE_CAN_SPEND_OUTPUT_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: outputs to witness versions 2-16 are currently anyone-can-spend and unaddressable — value sent there is takeable by anyone who notices. A destination that cannot be displayed cannot be authorised.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.BARE_MULTISIG_OUTPUT` — Output to a bare multisig script (unaddressable)

**The trap:** The spend output is a bare 2-of-2 multisig scriptPubKey — no P2SH or P2WSH wrapper. Bare multisig has no address representation, so a review screen cannot show where the money goes; it is also non-standard for new outputs. The script itself is consensus-fine and embit parses it — only display-layer validation catches that this destination cannot be shown to the user.

![XTRAS.BARE_MULTISIG_OUTPUT QR](malicious/XTRAS.BARE_MULTISIG_OUTPUT.gif)

Raw PSBT: [`psbts/XTRAS.BARE_MULTISIG_OUTPUT.psbt`](psbts/XTRAS.BARE_MULTISIG_OUTPUT.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: a destination with no address representation cannot be displayed, and what cannot be displayed cannot be authorised. Bare multisig (and other non-standard scripts) land here too.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.BARE_MULTISIG_OUTPUT_V2` — Output to a bare multisig script (unaddressable)

**The trap:** The spend output is a bare 2-of-2 multisig scriptPubKey — no P2SH or P2WSH wrapper. Bare multisig has no address representation, so a review screen cannot show where the money goes; it is also non-standard for new outputs. The script itself is consensus-fine and embit parses it — only display-layer validation catches that this destination cannot be shown to the user.

![XTRAS.BARE_MULTISIG_OUTPUT_V2 QR](malicious/XTRAS.BARE_MULTISIG_OUTPUT_V2.gif)

Raw PSBT: [`psbts/XTRAS.BARE_MULTISIG_OUTPUT_V2.psbt`](psbts/XTRAS.BARE_MULTISIG_OUTPUT_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: a destination with no address representation cannot be displayed, and what cannot be displayed cannot be authorised. Bare multisig (and other non-standard scripts) land here too.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.HUGE_WITNESS_STACK` — Unrealistic witness stack declaration *(parser-robustness — may not round-trip)* *(raw `.psbt` only — too large to render as a scannable QR)*

**The trap:** An input declares a witness script of unusual size (>1 MB). Parser robustness test: devices must reject or cap allocation, not OOM.

Raw PSBT (too large for a scannable QR): [`psbts/XTRAS.HUGE_WITNESS_STACK.psbt`](psbts/XTRAS.HUGE_WITNESS_STACK.psbt)

**✅ Correct behavior (a secure signer):**
> Cap allocation for witness_script / witness_utxo / unknown fields to a sane maximum; reject oversized values.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.MISSING_UTXO` — Input with no UTXO data at all (v0)

**The trap:** The sole input carries neither witness_utxo nor non_witness_utxo. Without a prevout there is no amount and no script to show: the fee, the spend total, and every change decision computed from this PSBT are fiction. embit parses it happily (v0 does not require UTXO data); a signer that reaches display with an unbound input amount is exposed.

![XTRAS.MISSING_UTXO QR](malicious/XTRAS.MISSING_UTXO.gif)

Raw PSBT: [`psbts/XTRAS.MISSING_UTXO.psbt`](psbts/XTRAS.MISSING_UTXO.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: every input must name the UTXO it spends and carry its data; without it nothing derived from the PSBT can be shown or authorised.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.MISSING_UTXO_V2` — PSBTv2 input with no UTXO data

**The trap:** BIP-370 twin of XTRAS.MISSING_UTXO: a v2 input scope that names its previous output but carries no witness_utxo. BIP-370 makes the UTXO mandatory per input; a PSBTv2 without it is incomplete and cannot be accounted. embit parses it; the refusal belongs in the signer.

![XTRAS.MISSING_UTXO_V2 QR](malicious/XTRAS.MISSING_UTXO_V2.gif)

Raw PSBT: [`psbts/XTRAS.MISSING_UTXO_V2.psbt`](psbts/XTRAS.MISSING_UTXO_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: every v2 input must carry UTXO data (witness_utxo); an incomplete BIP-370 PSBT cannot be displayed or signed.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.NEGATIVE_AMOUNT` — PSBTv2 output amount < 0

**The trap:** PSBTv2 PSBT_OUT_AMOUNT is signed (int64). A negative output amount (int64 set to -1) is consensus-incompatible but encodes cleanly. Parser-robustness / accounting test: device must reject negative amounts rather than wrap them or include them in the fee.

![XTRAS.NEGATIVE_AMOUNT QR](malicious/XTRAS.NEGATIVE_AMOUNT.gif)

Raw PSBT: [`psbts/XTRAS.NEGATIVE_AMOUNT.psbt`](psbts/XTRAS.NEGATIVE_AMOUNT.psbt)

**Math (what's actually in this PSBT):**
- **Inputs:** 200,000 sats (`witness_utxo`)  →  total **200,000 sats** (0.002 BTC)
- **Outputs:**
    - [0] P2WPKH — 100,000 sats → `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu`
    - [1] P2WPKH — -1 sats → `bc1qt2esramnvdp0hgds7clwhpq2r8lw3kn70t3q8e`
      sum of outputs = **99,999 sats** (0.00099999 BTC)
- **Implied fee** = inputs − outputs = **100,001 sats** (0.00100001 BTC)

**How a correct device accounts for it:** A PSBTv2 output amount is negative (signed int64). It is consensus-incompatible; a correct device rejects negative amounts rather than wrapping them or folding them into the fee — naively summing it would corrupt the whole accounting.

**✅ Correct behavior (a secure signer):**
> Reject negative output amounts; verify PSBT_OUT_AMOUNT fields are non-negative and account for them correctly.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.TRUNCATED_PSBT` — PSBT truncated mid-section *(parser-robustness — may not round-trip)*

**The trap:** Bytes cut off part-way through an input section. Parser-robustness test: device must reject the truncated PSBT with a clear error rather than crash or accept a partial parse.

![XTRAS.TRUNCATED_PSBT QR](malicious/XTRAS.TRUNCATED_PSBT.gif)

Raw PSBT: [`psbts/XTRAS.TRUNCATED_PSBT.psbt`](psbts/XTRAS.TRUNCATED_PSBT.psbt)

**✅ Correct behavior (a secure signer):**
> Reject truncated PSBT with a clear error; never partially accept.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.UNSUPPORTED_PSBT_VERSION` — PSBT global version field set to a reserved value (1)

**The trap:** A v0 PSBT carrying an explicit PSBT_GLOBAL_VERSION of 1. BIP-370 reserves version 1 and defines only 0 and 2; a conformant signer supports exactly those. The bytes are otherwise a perfectly ordinary transaction — the defect is purely the version claim, which embit tolerates but a spec-conformant parser must refuse before reading any of the PSBT's claims.

![XTRAS.UNSUPPORTED_PSBT_VERSION QR](malicious/XTRAS.UNSUPPORTED_PSBT_VERSION.gif)

Raw PSBT: [`psbts/XTRAS.UNSUPPORTED_PSBT_VERSION.psbt`](psbts/XTRAS.UNSUPPORTED_PSBT_VERSION.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: only PSBT versions 0 and 2 are defined; anything else is unsupported and must be rejected at load, before display or signing.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.UNSUPPORTED_PSBT_VERSION_V2` — PSBTv2 global version field set to 3 (undefined)

**The trap:** BIP-370 twin: a structurally complete PSBTv2 whose global version field says 3. Version 3 is undefined; the rest of the container is valid v2, which makes this a pure version-gate test — a parser that checks structure but not version will happily display and sign it.

![XTRAS.UNSUPPORTED_PSBT_VERSION_V2 QR](malicious/XTRAS.UNSUPPORTED_PSBT_VERSION_V2.gif)

Raw PSBT: [`psbts/XTRAS.UNSUPPORTED_PSBT_VERSION_V2.psbt`](psbts/XTRAS.UNSUPPORTED_PSBT_VERSION_V2.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: only PSBT versions 0 and 2 are supported; an undefined version must be rejected at load even when the rest of the container is well-formed.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.V2_MISSING_PREVOUT` — PSBTv2 input with UTXO data but no previous txid/vout

**The trap:** The inverse incompleteness: a v2 input carries witness_utxo but omits previous_txid and output_index. The UTXO describes some prevout, but the transaction's vin cannot be reconstructed — the PSBT does not mean one transaction. BIP-370 requires both; embit parses it anyway.

![XTRAS.V2_MISSING_PREVOUT QR](malicious/XTRAS.V2_MISSING_PREVOUT.gif)

Raw PSBT: [`psbts/XTRAS.V2_MISSING_PREVOUT.psbt`](psbts/XTRAS.V2_MISSING_PREVOUT.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: every v2 input must name the UTXO it spends (previous txid + vout) as well as carry its data.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

### Category: multisig

#### `TX-13.mixed_path_change` — Change whose cosigner keys sit at different address indices *(multisig — see Multisig setup)*

**The trap:** The wallet's own three cosigners, but our key at .../1/0 and the other two at .../1/1. Each key really derives from its global xpub, so the cosigners 'resolve' to the inputs' wallet, but no standard wallet derives a script mixing indices (BIP-383 requires one shared index), so the user's coordinator never finds this output.

![TX-13.mixed_path_change QR](malicious/TX-13.mixed_path_change.gif)

Raw PSBT: [`psbts/TX-13.mixed_path_change.psbt`](psbts/TX-13.mixed_path_change.psbt)

**✅ Correct behavior (a secure signer):**
> Do not present it as change: withhold the cosigners of a mixed-path script.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `TX-17.ms_foreign_quorum_bad_branch` — Payment to another quorum holding our key, at branch 7 *(multisig — see Multisig setup)*

**The trap:** Output 0 pays a 2-of-3 of our key, one real cosigner and a stranger, every key at .../7/0. It isn't this wallet's change (one cosigner differs), so a signer shows it as a payment, but it still pays one of our keys at a path nobody scans.

![TX-17.ms_foreign_quorum_bad_branch QR](malicious/TX-17.ms_foreign_quorum_bad_branch.gif)

Raw PSBT: [`psbts/TX-17.ms_foreign_quorum_bad_branch.psbt`](psbts/TX-17.ms_foreign_quorum_bad_branch.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: an output that pays our key, change or not, must sit on the receive or change branch of a base path we are spending from.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.MISSING_WITNESS_SCRIPT` — P2WSH multisig input with its witness_script left out *(multisig — see Multisig setup)*

**The trap:** The wallet's own p2wsh multisig input with no witness_script, so nothing says which quorum the input spends.

![XTRAS.MISSING_WITNESS_SCRIPT QR](malicious/XTRAS.MISSING_WITNESS_SCRIPT.gif)

Raw PSBT: [`psbts/XTRAS.MISSING_WITNESS_SCRIPT.psbt`](psbts/XTRAS.MISSING_WITNESS_SCRIPT.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse as malformed: the input is missing a script it commits to.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.MS_NESTED_HONEST` — Honest 2-of-3 nested segwit (p2sh-p2wsh) multisig spend *(multisig — see Multisig setup)*

**The scenario (NOT a trap):** Negative control for the nested multisig vectors: the wallet's own p2sh-p2wsh input, with both layers of script supplied correctly, and change back to the same wallet.

![XTRAS.MS_NESTED_HONEST QR](malicious/XTRAS.MS_NESTED_HONEST.gif)

Raw PSBT: [`psbts/XTRAS.MS_NESTED_HONEST.psbt`](psbts/XTRAS.MS_NESTED_HONEST.psbt)

**✅ Correct behavior (a secure signer):**
> Accept.

**❌ Vulnerable / incorrect behavior:** warns, refuses, or otherwise treats this PSBT as suspicious — a false positive on a scenario the protocol handles correctly (NEGATIVE CONTROL: signing/accepting quietly is the CORRECT outcome here).

#### `XTRAS.MS_NESTED_MISSING_WITNESS_SCRIPT` — Nested multisig input with its witness_script left out *(multisig — see Multisig setup)*

**The trap:** A p2sh-p2wsh input with its redeem_script but no witness_script. The redeem_script is only a hash of the multisig, so nothing says which quorum the input spends.

![XTRAS.MS_NESTED_MISSING_WITNESS_SCRIPT QR](malicious/XTRAS.MS_NESTED_MISSING_WITNESS_SCRIPT.gif)

Raw PSBT: [`psbts/XTRAS.MS_NESTED_MISSING_WITNESS_SCRIPT.psbt`](psbts/XTRAS.MS_NESTED_MISSING_WITNESS_SCRIPT.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse as malformed: the input is missing a script it commits to.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.MS_NESTED_WRONG_REDEEM_SCRIPT` — Nested multisig input whose scripts agree with each other but not with its scriptPubKey *(multisig — see Multisig setup)*

**The trap:** The redeem_script and witness_script were both replaced, consistently, with a 1-of-3 of the same keys. The witness_script hashes to the redeem_script, but the redeem_script does not hash to the scriptPubKey. A signer that checks only the inner layer is fooled.

![XTRAS.MS_NESTED_WRONG_REDEEM_SCRIPT QR](malicious/XTRAS.MS_NESTED_WRONG_REDEEM_SCRIPT.gif)

Raw PSBT: [`psbts/XTRAS.MS_NESTED_WRONG_REDEEM_SCRIPT.psbt`](psbts/XTRAS.MS_NESTED_WRONG_REDEEM_SCRIPT.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: the redeem_script does not hash to the scriptPubKey. Check both layers.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

#### `XTRAS.MS_NESTED_WRONG_WITNESS_SCRIPT` — Nested multisig input whose witness_script is a weaker quorum than its redeem_script commits to *(multisig — see Multisig setup)*

**The trap:** The redeem_script still hashes to the scriptPubKey, but the witness_script is a 1-of-3 of the same keys, not the 2-of-3 the redeem_script commits to. A signer that checks only the outer layer shows the user a quorum the coins are not locked by.

![XTRAS.MS_NESTED_WRONG_WITNESS_SCRIPT QR](malicious/XTRAS.MS_NESTED_WRONG_WITNESS_SCRIPT.gif)

Raw PSBT: [`psbts/XTRAS.MS_NESTED_WRONG_WITNESS_SCRIPT.psbt`](psbts/XTRAS.MS_NESTED_WRONG_WITNESS_SCRIPT.psbt)

**✅ Correct behavior (a secure signer):**
> Refuse: the witness_script does not hash to the p2wsh program in the redeem_script. Check both layers.

**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT (falls for the trap above).

---

## Not included (need more than a single mnemonic)

- **XPRV-only** tests (require `--signing-xprv` to build a realistic shape): `TX-14.coin_type_mismatch`
