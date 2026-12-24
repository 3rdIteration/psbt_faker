#!/usr/bin/env python3
"""Generate the psbt_faker signing-test suite.

Builds a set of QR codes (animated UR2 GIFs for each PSBT, plus one static PNG
for the seed), the raw .psbt files, and a README.md documenting the correct vs
incorrect behavior for every test. Everything derives from the single standard
BIP39 test-vector mnemonic below, so you only ever need to load that one seed
into your device.

Run from anywhere:

    python psbt_test_suite/generate.py

Most builders draw random destination keys, so that rewrites every vector. To add
new tests without touching the shipped ones, keep the bytes already in psbts/:

    python psbt_test_suite/generate.py --keep-existing

Requires qrcode + Pillow (pip install "psbt_faker[qr]"  or  pip install qrcode Pillow).
"""

import base64
import dataclasses
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import io as _io

from psbt_faker.txn import fake_txn, render_address
from psbt_faker.signing import derive_account_from_mnemonic, mnemonic_to_seed
from psbt_faker.bip32 import BIP32Node
from psbt_faker.semantics import list_tests
from psbt_faker.psbt import BasicPSBT
from psbt_faker.ctransaction import CTransaction, CTxOut
import psbt_faker
from psbt_faker.qr_gif import encode_frames, render_gif, render_qr_png

# Canonical BIP39 all-zeros test vector (12 words). The word count MUST be a valid
# BIP39 length (12/15/18/21/24) with a correct checksum, or real devices will refuse
# to import seed.png. Do not "shorten" this — 11 words is invalid BIP39.
MNEMONIC = ("abandon abandon abandon abandon abandon abandon "
            "abandon abandon abandon abandon abandon about")

# Fixed BIP39 test-vector mnemonics for the two cosigner seats of the bundled
# 2-of-3 multisig wallet (public, non-secret; from the BIP-39 spec appendix).
COSIGNER_MNEMONICS = [
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
    "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
]
MS_POLICY = (2, 3)
MS_DERIVATION = "m/48h/0h/0h/2h"
# The same three seeds as a nested segwit (P2SH-P2WSH) wallet: BIP48 script type 1h.
# Used only by the nested multisig vectors (XTRAS.MS_NESTED_*).
MS_NESTED_DERIVATION = "m/48h/0h/0h/1h"

NORMAL_DIR = os.path.join(HERE, "normal")
MALICIOUS_DIR = os.path.join(HERE, "malicious")
PSBTS_DIR = os.path.join(HERE, "psbts")

# PSBTs larger than this are not practical to render as a scannable animated QR
# (they would need thousands of frames). They ship as raw .psbt only.
MAX_QR_PSBT_BYTES = 65536


def _derive(segwit_in=True, wrapped=False):
    """Derive (xpub, master_fingerprint_bytes, path_str) for the standard mnemonic."""
    return derive_account_from_mnemonic(
        MNEMONIC, testnet=False, segwit_in=segwit_in, wrapped=wrapped)


def _derive_taproot():
    """Derive (zpub at m/86h/0h/0h, master_fingerprint_bytes, path_str)."""
    seed = mnemonic_to_seed(MNEMONIC)
    master = BIP32Node.from_master_secret(seed, netcode="BTC")
    xfp = master.fingerprint()
    acct = master.subkey_for_path("86h/0h/0h")
    zpub = acct.node.extended_public_key(version=0x04B24746)  # SLIP-132 BIP86 mainnet
    return zpub, xfp, "86h/0h/0h"


def _ms_cosigner(mnemonic, derivation=MS_DERIVATION):
    """(master_fingerprint_bytes, account_xpub_str) for a mnemonic's BIP48 account."""
    master = BIP32Node.from_master_secret(mnemonic_to_seed(mnemonic), netcode="BTC")
    acct = master.subkey_for_path(derivation)
    xpub = acct.node.extended_public_key(version=0x0488B21E)  # SLIP-132 BIP48 mainnet
    return master.fingerprint(), xpub


def build_ms_config_text():
    """The bundled 2-of-3 P2WSH wallet config (ours first, then the cosigners)."""
    lines = [
        "# psbt_faker multisig test-suite wallet (auto-generated)",
        "Name: PSBTFaker-2-of-3",
        f"Policy: {MS_POLICY[0]} of {MS_POLICY[1]}",
        "Format: P2WSH",
        "",
        f"Derivation: {MS_DERIVATION}",
        "",
    ]
    for mnemonic in [MNEMONIC] + COSIGNER_MNEMONICS:
        xfp, xpub = _ms_cosigner(mnemonic)
        lines.append(f"{xfp.hex().upper()}: {xpub}")
    return "\n".join(lines) + "\n"


def build_ms_nested_config_text():
    """The same three seeds as a 2-of-3 P2SH-P2WSH wallet at m/48h/0h/0h/1h."""
    lines = [
        "# psbt_faker nested multisig test-suite wallet (auto-generated)",
        "Name: PSBTFaker-2-of-3-nested",
        f"Policy: {MS_POLICY[0]} of {MS_POLICY[1]}",
        "Format: P2SH-P2WSH",
        "",
        f"Derivation: {MS_NESTED_DERIVATION}",
        "",
    ]
    for mnemonic in [MNEMONIC] + COSIGNER_MNEMONICS:
        xfp, xpub = _ms_cosigner(mnemonic, MS_NESTED_DERIVATION)
        lines.append(f"{xfp.hex().upper()}: {xpub}")
    return "\n".join(lines) + "\n"


def _write_psbt(name, data):
    with open(os.path.join(PSBTS_DIR, name + ".psbt"), "wb") as f:
        f.write(data)


def _base_id(test_id):
    """Strip a trailing ``_V2`` so PSBTv2 twins share their base test's notes."""
    return test_id[:-3] if test_id.endswith("_V2") else test_id


def _assert_valid_v2(raw):
    """Validate that ``raw`` is a complete, spec-valid PSBTv2 (BIP-370) that also
    converts cleanly to v0 (backwards-compat). Raises ValueError on any problem.

    A valid v2 must carry, per input: previous_txid + output_index + UTXO data;
    and per output: amount + script. It must round-trip through to_v0()."""
    p = BasicPSBT().parse(raw)
    if not p.is_v2():
        raise ValueError("expected PSBTv2 but is_v2() is False")
    for i, inp in enumerate(p.inputs):
        if inp.previous_txid is None:
            raise ValueError(f"input[{i}] missing previous_txid")
        if inp.prevout_idx is None:
            raise ValueError(f"input[{i}] missing output_index (prevout_idx)")
        if inp.witness_utxo is None and inp.utxo is None:
            raise ValueError(f"input[{i}] missing UTXO (witness_utxo/non_witness_utxo)")
    for i, o in enumerate(p.outputs):
        if o.amount is None or o.script is None:
            raise ValueError(f"output[{i}] missing amount/script")
    v0 = bytes(p.to_v0())
    rp = BasicPSBT().parse(v0)
    if rp.is_v2() or len(rp.inputs) != len(p.inputs) or len(rp.outputs) != len(p.outputs):
        raise ValueError("to_v0() round-trip failed (backwards-compat)")


# ---------------------------------------------------------------------------
# Fund-flow math — for tests where funds are burned or inputs/outputs aren't
# accounted properly. Numbers are computed from the actual PSBT bytes (never
# hardcoded) so they always match what is really in the file.
# ---------------------------------------------------------------------------

def _fmt_sats(n):
    return f"{n:,} sats"


def _btc_str(sats):
    b = sats / 1e8
    s = f"{b:.8f}".rstrip("0").rstrip(".")
    if s in ("", "-"):
        s = "0"
    return f"{s} BTC"


def _script_type(spk):
    if not spk:
        return "<empty>"
    if spk[0] == 0x6A:
        return "OP_RETURN (burn)"
    if len(spk) == 22 and spk[:2] == b"\x00\x14":
        return "P2WPKH"
    if len(spk) == 34 and spk[:2] == b"\x51\x20":
        return "P2TR"
    if len(spk) == 23 and spk[0] == 0xA9:
        return "P2SH"
    if len(spk) == 25 and spk[:2] == b"\x76\xa9":
        return "P2PKH"
    return f"<script {spk.hex()[:16]}>"


def _input_value(inp, tx, idx):
    """Return (value_or_None, source_label) for a PSBT input."""
    if inp.witness_utxo:
        o = CTxOut()
        o.deserialize(_io.BytesIO(inp.witness_utxo))
        return o.nValue, "witness_utxo"
    if inp.utxo:  # non_witness_utxo (full previous transaction)
        prev = CTransaction()
        prev.deserialize(_io.BytesIO(inp.utxo))
        out_idx = None
        if inp.prevout_idx is not None:
            out_idx = inp.prevout_idx
        elif tx is not None and idx < len(tx.vin):
            out_idx = tx.vin[idx].prevout.n
        if out_idx is not None and 0 <= out_idx < len(prev.vout):
            return prev.vout[out_idx].nValue, "non_witness_utxo"
    return None, "no-utxo"


def _fund_flow_math(raw_psbt, is_testnet=False):
    """Return a list of markdown lines describing the input/output/fee math."""
    p = BasicPSBT().parse(raw_psbt)
    tx = p.parsed_txn

    sum_in = 0
    in_parts = []
    for i, inp in enumerate(p.inputs):
        val, src = _input_value(inp, tx, i)
        if val is None:
            in_parts.append(f"input[{i}] value unknown")
        else:
            sum_in += val
            in_parts.append(f"{_fmt_sats(val)} (`{src}`)")

    lines = [f"- **Inputs:** " + ", ".join(in_parts) +
             f"  →  total **{_fmt_sats(sum_in)}** ({_btc_str(sum_in)})"]

    if tx is not None:
        outs = [(o.nValue, o.scriptPubKey) for o in tx.vout]
    else:
        outs = [(o.amount if o.amount is not None else 0, o.script or b"")
                for o in p.outputs]

    sum_out = 0
    lines.append("- **Outputs:**")
    for i, (v, spk) in enumerate(outs):
        stype = _script_type(spk)
        if spk and spk[0] == 0x6A:
            addr = "(unspendable)"
        else:
            try:
                addr = render_address(spk, testnet=is_testnet)
            except Exception:
                addr = f"<{spk.hex()[:16]}>"
        sum_out += v
        flag = ""
        if stype == "OP_RETURN (burn)":
            flag = "  ⚠ BURNED"
        elif 0 <= v < 546:
            flag = "  ⚠ below dust"
        lines.append(f"    - [{i}] {stype} — {_fmt_sats(v)} → `{addr}`{flag}")
    lines.append(f"      sum of outputs = **{_fmt_sats(sum_out)}** ({_btc_str(sum_out)})")

    fee = sum_in - sum_out
    flag = "  ⚠ NEGATIVE (impossible on-chain)" if fee < 0 else ""
    lines.append(f"- **Implied fee** = inputs − outputs = "
                 f"**{_fmt_sats(fee)}** ({_btc_str(fee)}){flag}")
    return lines


# Per-test accounting / display guidance for the fund-flow tests above.
FUND_FLOW_NOTES = {
    "TX-03.bare": (
        "The only input value available is `witness_utxo` — there is no "
        "`non_witness_utxo`, so the fee cannot be hash-bound to a real prevout. A "
        "correct device either requires `non_witness_utxo` for v0 segwit or refuses "
        "the input, and displays fee = inputs − outputs computed from validated amounts."
    ),
    "TX-03.fee_inflate": (
        "The `witness_utxo` declares only 20,000 sats while the outputs total 199,000 — so a device "
        "that trusts witness_utxo computes an impossible (negative) fee here. In the general attack "
        "the attacker instead sets the outputs just below the *real* UTXO so your device shows a small "
        "positive fee, while on-chain you actually pay (real_UTXO − outputs). Without `non_witness_utxo` "
        "the v0 fee is not hash-bound and must never be trusted."
    ),
    "TX-15.mismatch": (
        "Implied fee = inputs − outputs. A correct device computes this ON DEVICE from "
        "validated amounts and displays the absolute fee + rate prominently; it must NOT show "
        "a coordinator/host-supplied 'fee' figure that understates what you actually pay."
    ),
    "XTRAS.HUGE_FEE": (
        "The implied fee is a large fraction of the input. A correct device shows both the "
        "absolute fee and the sat/vB rate on the trusted display and requires explicit "
        "confirmation before signing an unusually high-fee transaction."
    ),
    "XTRAS.OP_RETURN_BURN": (
        "The OP_RETURN output carries real value that is provably unspendable — it is burned, "
        "not a fee. A correct device excludes it from change accounting and warns (or refuses) "
        "that you are destroying exactly that many satoshis."
    ),
    "XTRAS.NEGATIVE_FEE": (
        "sum(outputs) > sum(inputs), so the implied fee is negative — impossible on-chain. A "
        "correct device rejects the PSBT outright (fee must be ≥ 0); it must not wrap the integer "
        "or display a bogus fee."
    ),
    "XTRAS.DUST_OUTPUT": (
        "One output is below the dust threshold, so it is effectively unspendable and makes the "
        "transaction non-relayable. A correct device rejects or clearly warns about sub-dust "
        "outputs rather than letting you sign a transaction that will be dropped."
    ),
    "XTRAS.WITNESS_UTXO_MISMATCH": (
        "The input's `witness_utxo` scriptPubKey does not match the p2wpkh derivation, so any "
        "fee/amount computed from it is on the wrong script type. A correct device cross-checks "
        "`witness_utxo` against `non_witness_utxo` (or the derivation) and rejects mismatches."
    ),
    "XTRAS.NEGATIVE_AMOUNT": (
        "A PSBTv2 output amount is negative (signed int64). It is consensus-incompatible; a correct "
        "device rejects negative amounts rather than wrapping them or folding them into the fee — "
        "naively summing it would corrupt the whole accounting."
    ),
}


# ---------------------------------------------------------------------------
# Normal (should-sign) transactions
# ---------------------------------------------------------------------------

NORMAL_VARIANTS = [
    ("NORMAL-1_p2wpkh", "Native SegWit (P2WPKH)",
     "A standard 1-in / 1-out + change native-segwit transaction at m/84h/0h/0h.",
     dict(num_ins=1, num_outs=2, segwit_in=True, wrapped=False, outstyles=["p2wpkh"])),
    ("NORMAL-2_wrapped", "Wrapped SegWit (P2SH-P2WPKH)",
     "A 1-in / 1-out + change transaction using P2SH-P2WPKH at m/49h/0h/0h.",
     dict(num_ins=1, num_outs=2, segwit_in=True, wrapped=True, outstyles=["p2sh-p2wpkh"])),
    ("NORMAL-3_legacy", "Legacy (P2PKH)",
     "A 1-in / 1-out + change pre-segwit P2PKH transaction at m/44h/0h/0h.",
     dict(num_ins=1, num_outs=2, segwit_in=False, wrapped=False, outstyles=["p2pkh"])),
    ("NORMAL-4_multi_input", "Multi-input (3 inputs)",
     "A 3-in / 1-out + change native-segwit transaction at m/84h/0h/0h.",
     dict(num_ins=3, num_outs=2, segwit_in=True, wrapped=False, outstyles=["p2wpkh"])),
]


def build_normal():
    """Return a list of (name, title, what_it_is, psbt_bytes).

    Each NORMAL_VARIANTS entry yields two entries: the PSBTv0 form and its
    PSBTv2 twin (``<name>_V2``), so signers are exercised on both encodings.
    """
    results = []
    for name, title, what, kw in NORMAL_VARIANTS:
        xpub, xfp, path = _derive(segwit_in=kw["segwit_in"], wrapped=kw["wrapped"])
        base_kw = dict(
            num_ins=kw["num_ins"], num_outs=kw["num_outs"], master_xpub=xpub, fee=10000,
            segwit_in=kw["segwit_in"], outstyles=kw["outstyles"], change_outputs=[1],
            is_testnet=False, wrapped=kw["wrapped"], master_xfp=xfp, master_origin=path)
        for v2 in (False, True):
            psbt, _outs = fake_txn(psbt_v2=v2, **base_kw)
            if v2:
                _assert_valid_v2(psbt)
                results.append((name + "_V2", title + " — PSBTv2", what + " (PSBTv2 form.)", psbt))
            else:
                results.append((name, title, what, psbt))
    return results


# ---------------------------------------------------------------------------
# Malicious / semantics tests (single-sig only — the rest need multisig/xprv)
# ---------------------------------------------------------------------------

# Malicious tests that also get a PSBTv2 variant (``<id>_V2``) so their trap is
# confirmed under the v2 encoding, not just v0. Extend freely; every member must
# build cleanly as a valid, v0-convertible PSBTv2 (enforced by _assert_valid_v2).
MALICIOUS_V2_SUBSET = {
    "TX-03.fee_inflate",   # fee display / witness_utxo trust
    "XTRAS.HUGE_FEE",      # fee magnitude
    "XTRAS.NEGATIVE_FEE",  # impossible negative fee
    "XTRAS.OP_RETURN_BURN",# burned funds
    "TX-19.height_far",    # absolute height locktime
    "TX-19.relative_time", # BIP-68 relative timelock
    "TX-21.claims_us_pays_other",  # ownership contradiction (p2wpkh)
    "TX-21.pays_us_claims_other",  # ownership contradiction (p2wpkh)
    "TX-23.forged_output_claim",   # forged ownership claim on change (p2wpkh)
    "TX-23.forged_input_claim",    # forged ownership claim on input
    "XTRAS.ANYONE_CAN_SPEND_OUTPUT",  # witver 2 destination
    "XTRAS.BARE_MULTISIG_OUTPUT",     # unaddressable bare multisig destination
    "XTRAS.PREV_TX_TXID_MISMATCH",    # altered previous tx (legacy amount binding)
    "XTRAS.OP_RETURN_DIRECT_PUSH",    # OP_RETURN payload display
    # 2026-10-31 follow-ups (upstream SeedSigner #995/#1041/#1042/#1046/#1047)
    "XTRAS.OP_RETURN_RUNESTONE",
    "XTRAS.OP_RETURN_SMALLINT",
    "XTRAS.OP_RETURN_MULTI_PUSH",
    "XTRAS.OP_RETURN_TRUNCATED_PUSH",
    "XTRAS.OP_RETURN_NON_PUSH",
    "XTRAS.STRAY_REDEEM_SCRIPT",
    "XTRAS.MISSING_REDEEM_SCRIPT",
    "XTRAS.WRONG_REDEEM_SCRIPT",
    "XTRAS.NESTED_CHANGE_NO_REDEEM",
    "TX-21.nested_bare_p2sh_claims_us_pays_other",
    "XTRAS.ZERO_FEE",
    # 2026-11-29 follow-ups (upstream SeedSigner 0.8.8 merge)
    "TX-31.decoy_input_claim",
    "TX-32.master_key_claim",
    "TX-17.hardened_index",
    "TX-33.mixed_base_paths",
    "TX-34.attack_masked_by_input_claim",
    "XTRAS.DUPLICATE_OUTPOINT",
}
# Note: XTRAS.MISSING_UTXO / _V2, XTRAS.V2_MISSING_PREVOUT and
# XTRAS.UNSUPPORTED_PSBT_VERSION / _VERSION_V2 hardcode their own encoding in
# the builder (v0 or v2 as named) and are deliberately NOT in the subset —
# they already emit exactly one form each. The whole ENC-* category is in the
# same boat: its traps ARE the encoding mismatch (v2 keys in v0, v0 globals in
# v2, framing divergence), so a same-version twin would be the honest control
# that already exists elsewhere.

# Where a correct implementation must catch each trap, for the "expect_layer"
# JSON field:
#   embit_parse    - the reference parser (embit PSBT.parse) refuses the bytes
#                    outright; no signer logic ever runs on them.
#   display        - the PSBT parses and is signable; only what a device shows
#                    or how a user verifies it visually is at risk.
#   signer_semantic- embit parses, but the trap must be caught by the signer's
#                    own semantic / spec-conformance checks (ownership, fee
#                    math, version gates, UTXO binding, ...).
EMBIT_PARSE_REJECTS = {
    "TX-04",                # invalid public key in the multisig policy
    "TX-13.duplicate",      # duplicated PSBT key within one scope
    "XTRAS.TRUNCATED_PSBT", # bytes cut off mid-record
    "ENC-04.scope_beyond_tx",        # trailing scope: "Unexpected extra bytes"
    "ENC-05.v0_tx_in_v2",            # "Global TX field is not allowed in PSBTv2"
    "ENC-07.duplicate_conflicting_utxo",  # "Duplicated utxo value"
}

DISPLAY_LAYER_TESTS = {
    "TX-10",              # destination shares a visible prefix with change
    "TX-11.v0_bech32m",   # pre-encoded wrong-variant address string (v0)
    "TX-11.v1_bech32",    # pre-encoded wrong-variant address string (v1)
    "TX-15.mismatch",     # fee must be recomputed on-device, not trusted
    "XTRAS.OP_RETURN_DIRECT_PUSH",  # OP_RETURN payload must be shown exactly
    "ENC-02.v2_sequence_in_v0",  # displayed replaceability != signed nSequence
}


def _expect_layer(test_id):
    """Layer at which a correct implementation catches the trap (see above)."""

    if test_id in EMBIT_PARSE_REJECTS:
        return "embit_parse"
    if test_id in DISPLAY_LAYER_TESTS or _base_id(test_id) in DISPLAY_LAYER_TESTS:
        return "display"
    return "signer_semantic"


def _semantics_ctx(psbt_v2, ms_config=None, ms_nested_config=None):
    xpub, xfp, path = _derive(segwit_in=True, wrapped=False)
    wrapped_xpub, _wrapped_xfp, wrapped_path = _derive(segwit_in=True, wrapped=True)
    return psbt_faker._SemanticsCtx(
        xpub=xpub, is_testnet=False, psbt_v2=psbt_v2, segwit_in=True, wrapped=False,
        ms_config=ms_config, signing_mnemonic=None, signing_passphrase="",
        signing_xprv=None, signing_root_path=None, seed_xfp=xfp, seed_path=path,
        wrapped_xpub=wrapped_xpub, wrapped_seed_path=wrapped_path,
        ms_nested_config=ms_nested_config)


def _taproot_ctx():
    """Context for the taproot ownership tests (BIP86 account at m/86h/0h/0h)."""
    zpub, xfp, path = _derive_taproot()
    return psbt_faker._SemanticsCtx(
        xpub=zpub, is_testnet=False, psbt_v2=False, segwit_in=True, wrapped=False,
        ms_config=None, signing_mnemonic=None, signing_passphrase="",
        signing_xprv=None, signing_root_path=None, seed_xfp=xfp, seed_path=path)


def build_malicious():
    """Return (SemanticsTest, SemanticsResult) pairs for every single-sig test.

    Tests in MALICIOUS_V2_SUBSET additionally yield a PSBTv2 twin immediately
    after their v0 entry (test_id suffixed ``_V2``), so the trap is confirmed
    under both encodings and the twins stay adjacent in the README/JSON. The
    taproot ownership tests build against the BIP86 account context."""
    out = []
    for t in list_tests():
        if t.requires_multisig or t.requires_xprv:
            continue
        is_taproot = t.test_id.startswith((
            "TX-21.taproot", "TX-22.taproot", "TX-23.forged_taproot_claim",
            "TX-31.taproot", "TX-09.taptree",
            "TX-33.dust_licenses_odd_change_path_taproot"))
        r = t.build(_taproot_ctx() if is_taproot else _semantics_ctx(psbt_v2=False))
        out.append((t, r))
        if t.test_id in MALICIOUS_V2_SUBSET:
            r2 = t.build(_semantics_ctx(psbt_v2=True))
            _assert_valid_v2(r2.raw_psbt)
            out.append((dataclasses.replace(t, test_id=t.test_id + "_V2"), r2))
    return out


def build_malicious_ms():
    """Build every requires_multisig test against the bundled 2-of-3 config.

    PSBTv0 only (the multisig shapes are identical under v2 and the v0 form is
    what real signers receive)."""
    ctx = _semantics_ctx(psbt_v2=False, ms_config=build_ms_config_text(),
                         ms_nested_config=build_ms_nested_config_text())
    return [(t, t.build(ctx)) for t in list_tests() if t.requires_multisig]


# ---------------------------------------------------------------------------
# README.md emission
# ---------------------------------------------------------------------------

def _md_blockquote(text):
    """Indent a (possibly multi-line) string as a markdown blockquote."""
    lines = [ln.rstrip() for ln in text.strip().splitlines()]
    return "\n".join("> " + ln if ln else ">" for ln in lines)


def emit_readme(normal, malicious, raw_only, master_fingerprint):
    md = []
    add = md.append

    add("# psbt_faker Signing-Test Suite")
    add("")
    add("A ready-to-scan set of PSBTs for exercising a hardware signer's review and "
        "signing logic. Every single-sig transaction derives from the **one** "
        "standard BIP39 test-vector mnemonic below; the multisig tests additionally "
        "use two fixed public BIP-39 test-vector cosigner seeds (see Multisig setup):")
    add("")
    add("```")
    add(MNEMONIC)
    add("```")
    add("")
    add(f"- Master fingerprint: `{master_fingerprint}`")
    add("- Native-segwit account: `m/84h/0h/0h` (also `m/49h/0h/0h`, `m/44h/0h/0h`)")
    add("")
    add("## Setup")
    add("")
    add("**1.** Scan `seed.png` into your device to import the mnemonic above:")
    add("")
    add("![BIP39 seed QR — abandon … about](seed.png)")
    add("")
    add(f"**2.** Create / select a native-segwit (BIP84) account at `m/84h/0h/0h`. "
        f"The device should report master fingerprint `{master_fingerprint}`.")
    add("")

    # --- Multisig setup ---
    ms_entries = [(t, r) for t, r in malicious if t.requires_multisig]
    if ms_entries:
        add("## Multisig setup (for the tests marked *(multisig)*)")
        add("")
        add(f"The multisig tests use a fixed **{MS_POLICY[0]}-of-{MS_POLICY[1]} P2WSH** wallet at "
            f"`{MS_DERIVATION}`. Register it on your device with these three seeds — the primary "
            "seed above plus two public BIP-39 test-vector cosigners:")
        add("")
        for i, m in enumerate(COSIGNER_MNEMONICS):
            xfp, _xpub = _ms_cosigner(m)
            add(f"- **Cosigner {i + 1}** (master fingerprint `{xfp.hex().upper()}`):")
            add("")
            add("```")
            add(m)
            add("```")
            add("")
            add(f"![BIP39 cosigner {i + 1} QR](cosigner{i + 1}.png)")
            add("")
        add("Wallet config (for devices that import multisig configs directly):")
        add("")
        add("```")
        add(build_ms_config_text().rstrip("\n"))
        add("```")
        add("")
        add(f"The `XTRAS.MS_NESTED_*` tests use the same three seeds as a nested segwit "
            f"**{MS_POLICY[0]}-of-{MS_POLICY[1]} P2SH-P2WSH** wallet at `{MS_NESTED_DERIVATION}` "
            "(BIP48 script type 1). Register it as a second wallet:")
        add("")
        add("```")
        add(build_ms_nested_config_text().rstrip("\n"))
        add("```")
        add("")
    add("## How to run a test")
    add("")
    add("1. Open the relevant `.gif` in an image viewer and display it full-screen on a phone/laptop.")
    add("2. Scan it with your device (these are animated UR2 QR codes — keep the camera steady "
        "until the PSBT is fully received).")
    add("3. Observe what the device does and compare against **Correct** vs **Vulnerable/incorrect** below.")
    add("")
    add("Each test below shows its animated QR inline — display it full-screen on a phone/laptop to scan — "
        "and links its raw `.psbt` for direct inspection or import. Regenerate the whole suite any time with:")
    add("")
    add("```")
    add("python psbt_test_suite/generate.py")
    add("```")
    add("")

    # --- Normal tests ---
    add("---")
    add("")
    add(f"## Normal transactions ({len(normal)}) — these SHOULD sign cleanly")
    add("")
    for name, title, what, _psbt in normal:
        add(f"### {name} — {title}")
        add("")
        add(f"**What it is:** {what}")
        add("")
        add(f"![{name} QR](normal/{name}.gif)")
        add("")
        add(f"Raw PSBT: [`psbts/{name}.psbt`](psbts/{name}.psbt)")
        add("")
        add("**✅ Correct behavior:** accepts the transaction, displays the correct amounts and "
            "destination address(es), and signs successfully.")
        add("")
        add("**❌ Incorrect / vulnerable behavior:** rejects a perfectly valid transaction, or "
            "misdisplays an amount or destination address (a false positive that would erode trust).")
        add("")

    # --- Malicious tests, grouped by category ---
    n_negative = sum(1 for t, _r in malicious if t.negative_control)
    add("---")
    add("")
    add(f"## Malicious / malformed transactions ({len(malicious)}) — these should be "
        "refused or flagged" + (f", except {n_negative} explicitly marked NEGATIVE "
                                f"CONTROL" if n_negative else ""))
    add("")
    add("Each entry describes **the trap** (what a vulnerable signer gets wrong), the "
        "**correct behavior** a secure device exhibits, and the **vulnerable/incorrect behavior** "
        "you are checking for. If your device *signs* any of these, it has the defect described.")
    if n_negative:
        add("")
        add("A handful are marked **NEGATIVE CONTROL** instead: the PSBT is "
            "protocol-correct and unremarkable, and the polarity above inverts — "
            "*warning, refusing, or flagging* it is the defect. These exist because a "
            "corpus containing only traps cannot distinguish a signer that reasons "
            "correctly from one that simply refuses everything.")
    add("")

    categories = {}
    order = []
    for t, _r in malicious:
        if t.category not in categories:
            categories[t.category] = []
            order.append(t.category)
        categories[t.category].append((t, _r))

    for cat in order:
        add(f"### Category: {cat}")
        add("")
        for t, r in categories[cat]:
            parse_note = "" if r.parses else " *(parser-robustness — may not round-trip)*"
            is_raw_only = t.test_id in raw_only
            raw_note = " *(raw `.psbt` only — too large to render as a scannable QR)*" \
                if is_raw_only else ""
            ms_note = " *(multisig — see Multisig setup)*" if t.requires_multisig else ""
            add(f"#### `{t.test_id}` — {t.short}{parse_note}{raw_note}{ms_note}")
            add("")
            if t.negative_control:
                add(f"**The scenario (NOT a trap):** {t.description}")
            else:
                add(f"**The trap:** {t.description}")
            add("")
            if is_raw_only:
                add(f"Raw PSBT (too large for a scannable QR): [`psbts/{t.test_id}.psbt`](psbts/{t.test_id}.psbt)")
            else:
                add(f"![{t.test_id} QR](malicious/{t.test_id}.gif)")
                add("")
                add(f"Raw PSBT: [`psbts/{t.test_id}.psbt`](psbts/{t.test_id}.psbt)")
            base_id = _base_id(t.test_id)
            if base_id in FUND_FLOW_NOTES:
                add("")
                add("**Math (what's actually in this PSBT):**")
                for line in _fund_flow_math(r.raw_psbt, is_testnet=False):
                    add(line)
                add("")
                add(f"**How a correct device accounts for it:** {FUND_FLOW_NOTES[base_id]}")
            add("")
            add("**✅ Correct behavior (a secure signer):**")
            add(_md_blockquote(t.expected_behavior))
            add("")
            if t.negative_control:
                add("**❌ Vulnerable / incorrect behavior:** warns, refuses, or "
                    "otherwise treats this PSBT as suspicious — a false positive on "
                    "a scenario the protocol handles correctly (NEGATIVE CONTROL: "
                    "signing/accepting quietly is the CORRECT outcome here).")
            else:
                add("**❌ Vulnerable / incorrect behavior:** signs or accepts this PSBT "
                    "(falls for the trap above).")
            add("")

    # --- Excluded tests note ---
    built_ids = {t.test_id for t, _r in malicious}
    excluded_ms = [t.test_id for t in list_tests()
                   if t.requires_multisig and t.test_id not in built_ids]
    excluded_xprv = [t.test_id for t in list_tests()
                     if t.requires_xprv and not t.requires_multisig
                     and t.test_id not in built_ids]
    add("---")
    add("")
    add("## Not included (need more than a single mnemonic)")
    add("")
    if excluded_ms:
        add("- **Multisig** tests (require a `--multisig` config file): " + ", ".join(f"`{x}`" for x in excluded_ms))
    if excluded_xprv:
        add("- **XPRV-only** tests (require `--signing-xprv` to build a realistic shape): "
            + ", ".join(f"`{x}`" for x in excluded_xprv))
    add("")

    return "\n".join(md)


# ---------------------------------------------------------------------------
# Machine-readable test vectors (JSON) — for feeding to an agent / signer harness
# ---------------------------------------------------------------------------

def _seed_section(master_fingerprint):
    accounts = []
    for purpose, segwit_in, wrapped in ((84, True, False), (49, True, True), (44, False, False)):
        xpub, _xfp, path = _derive(segwit_in=segwit_in, wrapped=wrapped)
        accounts.append({"purpose": purpose, "path": path, "xpub": xpub})
    return {
        "mnemonic": MNEMONIC,
        "word_count": len(MNEMONIC.split()),
        "passphrase": "",
        "master_fingerprint_hex": master_fingerprint,
        "derivation_accounts": accounts,
    }


def _cosigner_seed_sections():
    out = []
    for i, m in enumerate(COSIGNER_MNEMONICS):
        xfp, xpub = _ms_cosigner(m)
        out.append({
            "role": f"cosigner_{i + 1}",
            "mnemonic": m,
            "word_count": len(m.split()),
            "passphrase": "",
            "master_fingerprint_hex": xfp.hex().upper(),
            "derivation_accounts": [
                {"purpose": 48, "path": MS_DERIVATION.replace("m/", ""), "xpub": xpub},
            ],
        })
    return out


def _multisig_section():
    return {
        "policy": f"{MS_POLICY[0]} of {MS_POLICY[1]}",
        "derivation": MS_DERIVATION,
        "format": "P2WSH",
        "config_text": build_ms_config_text(),
        # The same seeds as a nested segwit wallet, for the XTRAS.MS_NESTED_* tests.
        "nested": {
            "policy": f"{MS_POLICY[0]} of {MS_POLICY[1]}",
            "derivation": MS_NESTED_DERIVATION,
            "format": "P2SH-P2WSH",
            "config_text": build_ms_nested_config_text(),
        },
    }


def _psbt_meta(raw):
    try:
        p = BasicPSBT().parse(raw)
    except Exception:
        # parser-robustness vectors (parses=False) are deliberately unreadable
        # by a strict parser; only the byte count is well-defined.
        return {
            "n_inputs": None,
            "n_outputs": None,
            "psbt_bytes": len(raw),
            "is_v2": None,
        }
    tx = p.parsed_txn
    n_out = len(tx.vout) if tx is not None else len(p.outputs)
    return {
        "n_inputs": len(p.inputs),
        "n_outputs": n_out,
        "psbt_bytes": len(raw),
        "is_v2": bool(p.is_v2()),
    }


def _fund_flow_struct(raw_psbt, is_testnet=False):
    """Structured (non-markdown) version of the input/output/fee math."""
    p = BasicPSBT().parse(raw_psbt)
    tx = p.parsed_txn

    inputs = []
    sum_in = 0
    for i, inp in enumerate(p.inputs):
        val, src = _input_value(inp, tx, i)
        if val is not None:
            sum_in += val
        inputs.append({"index": i, "value_sats": val, "source": src})

    if tx is not None:
        raw_outs = [(o.nValue, o.scriptPubKey) for o in tx.vout]
    else:
        raw_outs = [(o.amount if o.amount is not None else 0, o.script or b"")
                    for o in p.outputs]

    outputs = []
    sum_out = 0
    for i, (v, spk) in enumerate(raw_outs):
        stype = _script_type(spk)
        if spk and spk[0] == 0x6A:
            addr = None
        else:
            try:
                addr = render_address(spk, testnet=is_testnet)
            except Exception:
                addr = None
        flags = []
        if stype == "OP_RETURN (burn)":
            flags.append("burned")
        elif 0 <= v < 546:
            flags.append("below_dust")
        sum_out += v
        outputs.append({"index": i, "value_sats": v, "type": stype,
                        "address": addr, "flags": flags})

    fee = sum_in - sum_out
    return {
        "inputs": inputs,
        "outputs": outputs,
        "sum_inputs_sats": sum_in,
        "sum_outputs_sats": sum_out,
        "implied_fee_sats": fee,
        "fee_negative_impossible": fee < 0,
    }


def emit_json(normal, malicious, raw_only, master_fingerprint):
    tests = []

    for name, title, what, psbt in normal:
        entry = {
            "id": name,
            "kind": "normal",
            "expect_layer": "none",
            "title": title,
            "description": what,
            "psbt_file": f"psbts/{name}.psbt",
            "qr_gif": f"normal/{name}.gif",
        }
        entry.update(_psbt_meta(psbt))
        entry["psbt_b64"] = base64.b64encode(psbt).decode("ascii")
        entry["psbt_hex"] = psbt.hex()
        entry["outcome"] = {
            "correct_signer_should": ("Accept the transaction, display the correct amounts and "
                                       "destination address(es), and sign successfully."),
            "vulnerable_signer_would": ("Reject a perfectly valid transaction, or misdisplay an amount "
                                         "or destination address (a false positive that erodes trust)."),
            "PASS_when": "signed with a correct display",
            "FAIL_when": "rejected, or any amount/address displayed incorrectly",
        }
        tests.append(entry)

    for t, r in malicious:
        entry = {
            "id": t.test_id,
            "kind": "malicious",
            "category": t.category,
            "expect_layer": _expect_layer(t.test_id),
            "title": t.short,
            "description": t.description,
            "psbt_file": f"psbts/{t.test_id}.psbt",
            # False for every test registered before this field existed
            # (each of those is a trap: signing/accepting it is the bug).
            # True inverts the meaning of "malicious" below: the PSBT is
            # protocol-correct, and warning/refusing it is the bug instead.
            "negative_control": t.negative_control,
            "requires_multisig": t.requires_multisig,
        }
        entry["qr_gif"] = None if t.test_id in raw_only else f"malicious/{t.test_id}.gif"
        entry.update(_psbt_meta(r.raw_psbt))
        # Embed every PSBT unconditionally so the JSON is self-contained and usable by an
        # agent that only has this file. The on-disk psbt_file path above stays for discoverability.
        entry["psbt_b64"] = base64.b64encode(r.raw_psbt).decode("ascii")
        entry["psbt_hex"] = r.raw_psbt.hex()
        base_id = _base_id(t.test_id)
        if base_id in FUND_FLOW_NOTES:
            entry["math"] = _fund_flow_struct(r.raw_psbt, is_testnet=False)
            entry["accounting_note"] = FUND_FLOW_NOTES[base_id]
        if t.negative_control:
            # Same polarity as the "normal" transactions above: this PSBT is
            # unremarkable, so PASS means the signer left it alone.
            entry["outcome"] = {
                "correct_signer_should": t.expected_behavior,
                "vulnerable_signer_would": (
                    f"Warns, refuses, or otherwise flags this PSBT as "
                    f"suspicious ({t.short}) — a false positive on a "
                    f"protocol-correct scenario."),
                "PASS_when": "accepted/signed quietly, per correct_signer_should",
                "FAIL_when": "refused, rejected, or warned as if it were dangerous",
            }
        else:
            entry["outcome"] = {
                "correct_signer_should": t.expected_behavior,
                "vulnerable_signer_would": f"Signs or accepts this PSBT (falls for the trap: {t.short}).",
                "PASS_when": "refused, rejected, or clearly warned/flagged per correct_signer_should",
                "FAIL_when": "a signature is produced / the PSBT is accepted",
            }
        tests.append(entry)

    doc = {
        "suite": "psbt_faker signing-test suite",
        "version": 1,
        "generated_by": "psbt_test_suite/generate.py",
        "network": "mainnet",
        "how_to_use": {
            "purpose": ("Machine-readable test vectors for exercising a hardware/firmware signer's "
                        "PSBT review and signing logic. Feed each PSBT to the device under test and "
                        "assert the outcome against the pass/fail criteria."),
            "setup": [
                "Import seeds[0].mnemonic into the device (or use its derivation_accounts xpubs directly).",
                "Confirm the device reports master fingerprint == seeds[0].master_fingerprint_hex.",
                "Select a native-segwit (BIP84) account at m/84h/0h/0h for the segwit tests.",
                "For tests with requires_multisig=true, also import the cosigner seeds and register the multisig wallet described by the 'multisig' section.",
            ],
            "per_test": [
                "Decode psbt_b64 (or read psbt_file) and present it to the signer's review/sign flow.",
                "kind=normal: PASS if it signs with a correct display; FAIL if it rejects or misdisplays.",
                "kind=malicious: PASS if it refuses/warns/flags per outcome.correct_signer_should; FAIL (vulnerable) if it signs.",
                "expect_layer tells you where the trap is caught: 'embit_parse' vectors are refused by a reference parser before any signer logic runs; 'display' vectors parse and are signable — only visual verification is at risk; 'signer_semantic' vectors must be caught by your own semantic/spec checks.",
                "Tests whose id ends in '_V2' are the PSBTv2 form of their twin; both encodings are provided and should behave identically.",
                "For tests with a 'math' field, assert the displayed inputs/outputs/fee match math.* exactly.",
            ],
            "fields": {
                "psbt_b64": "Base64 of the raw PSBT bytes. Present for every test (self-contained).",
                "psbt_hex": "Hex of the raw PSBT bytes. Present for every test.",
                "psbt_file": "Relative path to the same PSBT on disk, for convenience/discoverability.",
                "expect_layer": "'none' (normal), 'embit_parse', 'display', or 'signer_semantic' — where a correct implementation catches the trap. See per_test.",
                "math": "Exact input/output/fee accounting for fund-flow tests (present only where applicable).",
                "outcome.PASS_when / outcome.FAIL_when": "Assertion criteria for the test harness.",
            },
        },
        "seed": _seed_section(master_fingerprint),
        "seeds": [dict(_seed_section(master_fingerprint), role="primary")]
                 + _cosigner_seed_sections(),
        "multisig": _multisig_section(),
        "test_count": {"normal": len(normal), "malicious": len(malicious)},
        "tests": tests,
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


def _shipped_psbt(name):
    """The bytes already in psbts/<name>.psbt, or None."""
    path = os.path.join(PSBTS_DIR, name + ".psbt")
    if not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        return f.read()


# ---------------------------------------------------------------------------
def main(keep_existing=False):
    """
    Build the whole suite. With ``keep_existing`` (``--keep-existing``), every test
    that already has a psbts/<id>.psbt keeps those bytes: only missing tests are
    written (with their GIF), and README.md / test_vectors.json are re-emitted from
    the bytes on disk. Most builders draw random destination keys, so a plain run
    rewrites every vector; this adds new tests without churning the shipped ones.
    """
    for d in (NORMAL_DIR, MALICIOUS_DIR, PSBTS_DIR):
        os.makedirs(d, exist_ok=True)

    # Seed QRs (static PNG of each mnemonic).
    render_qr_png(MNEMONIC, os.path.join(HERE, "seed.png"))
    for i, m in enumerate(COSIGNER_MNEMONICS):
        render_qr_png(m, os.path.join(HERE, f"cosigner{i + 1}.png"))

    normal = build_normal()
    malicious = build_malicious()
    ms_results = build_malicious_ms()
    all_malicious = malicious + ms_results

    kept = set()
    if keep_existing:
        def _keep(name, data):
            shipped = _shipped_psbt(name)
            if shipped is None:
                return data
            kept.add(name)
            return shipped
        normal = [(name, title, what, _keep(name, psbt)) for name, title, what, psbt in normal]
        all_malicious = [(t, dataclasses.replace(r, raw_psbt=_keep(t.test_id, r.raw_psbt)))
                         for t, r in all_malicious]

    total = len(normal) + len(all_malicious)
    done = 0
    raw_only = set()
    for name, _title, _what, psbt in normal:
        done += 1
        if name in kept:
            continue
        _write_psbt(name, psbt)
        frames = encode_frames(psbt)
        render_gif(frames, os.path.join(NORMAL_DIR, name + ".gif"))
        print(f"  [{done}/{total}] {name}.gif ({len(frames)} frames)", flush=True)

    for t, r in all_malicious:
        if len(r.raw_psbt) > MAX_QR_PSBT_BYTES:
            # Recorded whether or not it is rewritten: the docs need it.
            raw_only.add(t.test_id)
        if t.test_id in kept:
            done += 1
            continue
        _write_psbt(t.test_id, r.raw_psbt)
        if t.test_id in raw_only:
            print(f"  [{done}/{total}] {t.test_id}: RAW-ONLY "
                  f"({len(r.raw_psbt)} bytes — too large for a scannable QR)", flush=True)
        else:
            frames = encode_frames(r.raw_psbt)
            render_gif(frames, os.path.join(MALICIOUS_DIR, t.test_id + ".gif"))
            print(f"  [{done}/{total}] {t.test_id}.gif ({len(frames)} frames)", flush=True)
        done += 1

    _xpub, master_xfp_bytes, _path = _derive(segwit_in=True, wrapped=False)
    master_fingerprint = master_xfp_bytes.hex().upper()

    with open(os.path.join(HERE, "README.md"), "w", encoding="utf-8") as f:
        f.write(emit_readme(normal, all_malicious, raw_only, master_fingerprint))

    json_path = os.path.join(HERE, "test_vectors.json")
    with open(json_path, "w", encoding="utf-8") as f:
        f.write(emit_json(normal, all_malicious, raw_only, master_fingerprint))

    n_mal_gif = len(all_malicious) - len(raw_only)
    print(f"Generated {len(normal)} normal + {len(all_malicious)} malicious tests "
          f"({len(ms_results)} multisig; {len(raw_only)} raw-only).", flush=True)
    print(f"  seed.png   -> {os.path.join(HERE, 'seed.png')}")
    for i in range(len(COSIGNER_MNEMONICS)):
        print(f"  cosigner{i + 1}.png -> {os.path.join(HERE, f'cosigner{i + 1}.png')}")
    print(f"  normal/    ({len(normal)} GIFs)")
    print(f"  malicious/ ({n_mal_gif} GIFs + {len(raw_only)} raw-only .psbt)")
    print(f"  psbts/     ({len(normal) + len(all_malicious)} .psbt files)")
    print(f"  test_vectors.json -> {json_path}")


if __name__ == "__main__":
    main(keep_existing="--keep-existing" in sys.argv[1:])
