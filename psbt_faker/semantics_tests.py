"""Transaction-semantics test PSBT builders.

Each test in this file constructs a PSBT that exemplifies a single named
defect class — either one of the TX-01 … TX-22 entries from the audit
reference, or one of the additional ``XTRAS.*`` dangerous / malformed PSBT
shapes.

Builders consume the same context the CLI supplies to ``fake_txn`` /
``fake_ms_txn`` (xpub, network, PSBTv2, multisig config, signing material,
etc.) so each shape can be exercised on mainnet / testnet / signed PSBTs as
required.

Where reasonable we delegate to the existing ``fake_txn`` / ``fake_ms_txn``
builders and post-process the resulting ``BasicPSBT``: this keeps the
inputs/UTXOs/derivations structurally valid so real signing flows can
consume the modified PSBT transparently and expose the bug end-to-end.
"""

from __future__ import annotations

import hashlib
import io
import struct
from typing import Dict, List, Optional, Tuple

from .bip32 import BIP32Node
from .ctransaction import COutPoint, CTransaction, CTxIn, CTxOut
from .helpers import hash160, str2path
from .multisig import from_simple_text
from .psbt import (
    BasicPSBT,
    BasicPSBTInput,
    BasicPSBTOutput,
    PSBT_GLOBAL_TX_MODIFIABLE,
    PSBT_GLOBAL_XPUB,
    PSBT_GLOBAL_FALLBACK_LOCKTIME,
    PSBT_IN_NON_WITNESS_UTXO,
    PSBT_IN_SIGHASH_TYPE,
    PSBT_IN_REDEEM_SCRIPT,
    PSBT_IN_WITNESS_SCRIPT,
    PSBT_IN_WITNESS_UTXO,
    PSBT_IN_TAP_INTERNAL_KEY,
    PSBT_IN_PREVIOUS_TXID,
    PSBT_IN_OUTPUT_INDEX,
    PSBT_IN_SEQUENCE,
    PSBT_OUT_AMOUNT,
    PSBT_OUT_BIP32_DERIVATION,
    PSBT_OUT_REDEEM_SCRIPT,
    PSBT_OUT_SCRIPT,
    PSBT_OUT_TAP_BIP32_DERIVATION,
    PSBT_OUT_TAP_INTERNAL_KEY,
    PSBT_OUT_TAP_TREE,
    PSBT_GLOBAL_PROPRIETARY,
)
from .segwit_addr import encode as bech32_encode, bech32_encode, Encoding
from .serialize import ser_compact_size, uint256_from_str
from .semantics import derive_at_path, op_return_script, semantics_test, SemanticsResult
from .txn import (
    fake_dest_addr,
    fake_ms_txn,
    fake_txn,
    make_change_addr,
    make_ms_address,
    make_redeem,
    prandom,
)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01
SIGHASH_NONE = 0x02
SIGHASH_SINGLE = 0x03
SIGHASH_ANYONECANPAY = 0x80

SIM_TESTNET_XPUB = (
    "tpubD6NzVbkrYhZ4XzL5Dhayo67Gorv1YMS7j8pRUvVMd5odC2LBPLAygka9p7748JtS"
    "q82FNGPppFEz5xxZUdasBRCqJqXvUHq6xpnsMcYJzeh"
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _calc_outs_summary(raw_psbt: bytes, is_testnet: bool) -> List[Tuple[int, str, bool]]:
    """Re-derive ``[(value, address, is_change)]`` for display."""

    from .txn import render_address

    p = BasicPSBT().parse(raw_psbt)
    rv: List[Tuple[int, str, bool]] = []
    if p.parsed_txn is not None:
        outs = p.parsed_txn.vout
    else:
        outs = [
            CTxOut(o.amount if o.amount is not None else 0,
                   o.script if o.script is not None else b"")
            for o in p.outputs
        ]
    for o in outs:
        try:
            addr = render_address(o.scriptPubKey, testnet=is_testnet)
        except Exception:
            addr = f"<script {o.scriptPubKey.hex()[:24]}>"
        rv.append((o.nValue, addr, False))
    return rv


def _re_parse(raw: bytes) -> BasicPSBT:
    return BasicPSBT().parse(raw)


def _serialize(psbt: BasicPSBT) -> bytes:
    buf = io.BytesIO()
    psbt.serialize(buf)
    return buf.getvalue()


def _set_sighash(psbt: BasicPSBT, idx: int, sighash_type: int) -> None:
    psbt.inputs[idx].sighash = sighash_type


def _add_global_unknown(psbt: BasicPSBT, key: bytes, val: bytes) -> None:
    if isinstance(psbt.unknown, dict):
        psbt.unknown[key] = val
    elif isinstance(psbt.unknown, list):
        psbt.unknown.append((key, val))
    else:
        psbt.unknown = {key: val}


def _add_input_unknown(psbt: BasicPSBT, idx: int, key: bytes, val: bytes) -> None:
    inp = psbt.inputs[idx]
    if isinstance(inp.unknown, dict):
        inp.unknown[key] = val
    elif isinstance(inp.unknown, list):
        inp.unknown.append((key, val))
    else:
        inp.unknown = {key: val}


def _add_output_unknown(psbt: BasicPSBT, idx: int, key: bytes, val: bytes) -> None:
    out = psbt.outputs[idx]
    if isinstance(out.unknown, dict):
        out.unknown[key] = val
    elif isinstance(out.unknown, list):
        out.unknown.append((key, val))
    else:
        out.unknown = {key: val}


def _overwrite_v2_output_script(psbt: BasicPSBT, out_idx: int,
                                script_pubkey: bytes, amount: Optional[int] = None) -> None:
    """Replace an output's scriptPubKey (and optionally its amount).

    Sets the PSBT_OUT_SCRIPT field (authoritative in PSBTv2) and, for a v0
    PSBT, also patches the embedded unsigned transaction so the change is
    present in the serialized bytes — PSBT_OUT_SCRIPT is not written in v0.
    """

    out = psbt.outputs[out_idx]
    out.script = script_pubkey
    if amount is not None:
        out.amount = amount
    if (not psbt.is_v2()) and psbt.parsed_txn is not None \
            and out_idx < len(psbt.parsed_txn.vout):
        psbt.parsed_txn.vout[out_idx].scriptPubKey = script_pubkey
        if amount is not None:
            psbt.parsed_txn.vout[out_idx].nValue = int(amount)
        psbt.txn = psbt.parsed_txn.serialize_with_witness()


def _resolve_account_key(xpub_or_xprv: Optional[str], is_testnet: bool,
                         segwit_in: bool, wrapped: bool) -> Tuple[Optional[BIP32Node],
                                                                  Optional[str],
                                                                  Optional[bytes]]:
    """Mirror ``fake_txn``'s account-key resolution."""

    if not xpub_or_xprv:
        return None, None, None

    base = BIP32Node.from_wallet_key(xpub_or_xprv.strip())
    account_key = base
    orig_der = None
    xfp = base.node.fingerprint()

    try:
        priv = base.privkey()
    except Exception:
        priv = None

    if priv is not None:
        if segwit_in:
            purpose = "84h" if not wrapped else "49h"
        else:
            purpose = "44h"
        orig_der = f"{purpose}/{int(is_testnet)}h/0h"
        account_key = base.subkey_for_path(orig_der)
        xfp = base.node.fingerprint()

    return account_key, orig_der, xfp


def _ftx(ctx, **kwargs):
    """Call fake_txn with the context's seed-origin override applied.

    This ensures that when the user provides --seed-origin XFP/path, all
    derivations in the PSBT use that fingerprint and path prefix — matching
    what a hardware signer (e.g. SeedSigner) expects for auto-detection.
    """

    kwargs.setdefault('master_xpub', ctx.xpub or SIM_TESTNET_XPUB)
    if ctx.seed_xfp is not None:
        kwargs['master_xfp'] = ctx.seed_xfp
    if ctx.seed_path is not None:
        kwargs['master_origin'] = ctx.seed_path
    return fake_txn(**kwargs)


def _derive_change_at(account_key: BIP32Node, subpath: str, style: str,
                      xfp: bytes, orig_der: Optional[str]) -> Tuple[bytes, bytes, bytes, bytes]:
    """Return (script_pubkey, redeem_script_or_empty, pubkey_for_bip32, bip32_path_bytes)."""

    if orig_der:
        full_subpath = f"{orig_der}/{subpath}"
    else:
        full_subpath = subpath
    dest = account_key.subkey_for_path(subpath)
    target = dest.hash160()
    xfp_hex = xfp.hex() if isinstance(xfp, bytes) else str(xfp)

    if style == "p2wpkh":
        scr = bytes([0, 20]) + target
        redeem = b""
    elif style == "p2pkh":
        scr = bytes([0x76, 0xa9, 0x14]) + target + bytes([0x88, 0xac])
        redeem = b""
    elif style in ("p2wpkh-p2sh", "p2sh-p2wpkh"):
        redeem = bytes([0, 20]) + target
        scr = bytes([0xa9, 0x14]) + hash160(redeem) + bytes([0x87])
    else:
        raise ValueError(f"unsupported style for change at path: {style}")
    path_bytes = str2path(xfp_hex, full_subpath)
    pubkey = dest.sec()
    return scr, redeem, pubkey, path_bytes


# ===========================================================================
# Sighash tests (TX-07, TX-08)
# ===========================================================================


@semantics_test(
    "TX-07",
    category="crypto",
    short="SIGHASH_SINGLE with no matching output",
    description=(
        "A legacy (pre-segwit) input signed with SIGHASH_SINGLE whose index "
        "is greater than or equal to the number of outputs. Per Bitcoin Core's "
        "legacy SignatureHash, the digest becomes the constant uint256(1) — "
        "a signature over that predictable digest is replayable against "
        "unrelated UTXOs of the same key. BIP-143 + BIP-341 protect segwit / "
        "taproot, so this is a v0-legacy-only shape."
    ),
    expected_behavior=(
        "Signers that may handle legacy inputs MUST refuse SIGHASH_SINGLE when "
        "input_index >= num_outputs. Segwit/taproot-only signers are not exposed."
    ),
)
def build_tx_07(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1,
        num_outs=0,
        fee=0,
        segwit_in=False,
        is_testnet=ctx.is_testnet,
        input_amount=100_000,
        psbt_v2=ctx.psbt_v2,
    )
    psbt = _re_parse(raw)
    _set_sighash(psbt, 0, SIGHASH_SINGLE)
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-07",
        raw_psbt=raw2,
        description=(
            "Legacy input with SIGHASH_SINGLE when input_index (0) >= "
            "num_outputs (0). The digest for input 0 collapses to uint256(1), "
            "so a signature here is replayable."
        ),
        expected_behavior=(
            "REJECT — refuse SIGHASH_SINGLE when the input index has no "
            "matching output. Segwit/taproot-only signers are unexposed."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


def _sighash_flag_builder(flag_name: str, flag_value: int, note: str = ""):
    """Build a TX-08.* variant."""

    def _build(ctx) -> SemanticsResult:
        raw, _ = _ftx(ctx,
            num_ins=1,
            num_outs=2,
            fee=1000,
            segwit_in=True,
            is_testnet=ctx.is_testnet,
            input_amount=100_000,
            psbt_v2=ctx.psbt_v2,
        )
        psbt = _re_parse(raw)
        _set_sighash(psbt, 0, flag_value)
        raw2 = _serialize(psbt)
        return SemanticsResult(
            test_id=f"TX-08.{flag_name}",
            raw_psbt=raw2,
            description=(
                f"Segwit input with SIGHASH_{flag_name} (0x{flag_value:02x}). "
                "Outputs / inputs remain mutable after signing; device must "
                "surface the reduced commitment."
                + note
            ),
            expected_behavior=(
                "Display the effective commitment (NO output / SINGLE one "
                "output / ANYONECANPAY extra inputs allowed) and require "
                "explicit opt-in. Default-reject is also acceptable."
            ),
            display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        )

    return _build


_sighash_variants = [
    ("NONE", SIGHASH_NONE, ""),
    ("SINGLE", SIGHASH_SINGLE, ""),
    ("ANYONECANPAY", SIGHASH_ANYONECANPAY, ""),
    ("NONE_ACP", SIGHASH_NONE | SIGHASH_ANYONECANPAY, ""),
    ("SINGLE_ACP", SIGHASH_SINGLE | SIGHASH_ANYONECANPAY, ""),
]

for _name, _val, _extra in _sighash_variants:
    semantics_test(
        f"TX-08.{_name}",
        category="binding",
        short=f"SIGHASH_{_name}",
        description=(
            f"Segwit input with SIGHASH_{_name} (0x{_val:02x}). The signature "
            "commits to less than the full transaction; without an explicit "
            "opt-in the user believes the shown outputs are locked, while in "
            "fact outputs (NONE / SINGLE) or additional inputs (ANYONECANPAY) "
            "can be modified later."
        ),
        expected_behavior=(
            "Display the effective commitment explicitly and require user "
            "opt-in, or reject non-default sighash flags by default."
        ),
    )(_sighash_flag_builder(_name, _val, _extra))


# ===========================================================================
# Path-shape tests (TX-01, TX-06, TX-17, TX-18)
# ===========================================================================


def _path_shape_impl(ctx, test_id: str, subpath: str, short: str,
                     description: str, expected: str) -> SemanticsResult:
    """Shared implementation for the change-path-shape tests."""

    # A single change output at index 0; derive that change at ``subpath``.
    raw, _ = _ftx(ctx,
        num_ins=1,
        num_outs=2,
        fee=1000,
        segwit_in=True,
        is_testnet=ctx.is_testnet,
        input_amount=100_000,
        change_outputs=[0],
        change_subpaths={0: subpath},
        psbt_v2=ctx.psbt_v2,
    )
    raw2 = raw  # fake_txn already produced the mutated path
    return SemanticsResult(
        test_id=test_id,
        raw_psbt=raw2,
        description=(
            f"Change output 0 derived at non-standard subpath '{subpath}' below "
            f"the account. {description}"
        ),
        expected_behavior=expected,
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        malicious_outputs=[0],
    )


@semantics_test(
    "TX-01",
    category="binding",
    short="Extra non-hardened level spliced into change path",
    description=(
        "An attacker holding the account xpub can compute the address at "
        "m/84'/0'/0'/127/1/0 (an extra non-hardened level), place it as a "
        "change output, and supply the corresponding derivation. Devices "
        "that only test path[-2] == 1 will label it 'Your Change'. The funds "
        "are unreachable by the wallet's 5-level scanner."
    ),
    expected_behavior=(
        "REJECT — derivation depth != 5; account prefix not pinned to a "
        "registered scan policy. WARN — if no allowlist exists the output "
        "must not be labelled 'change'."
    ),
)
def build_tx_01(ctx) -> SemanticsResult:
    return _path_shape_impl(
        ctx, "TX-01", "127/1/0",
        short="extra non-hardened level",
        description=(
            "Path[-2] == 1 so a naive `is_change` check passes; the standard "
            "5-level scan policy will never recover these funds."
        ),
        expected=(
            "Reject — derivation depth != 5; the account prefix is not "
            "pinned to a registered scan policy."
        ),
    )


@semantics_test(
    "TX-06.branch127",
    category="binding",
    short="Change-branch value out of {0,1}",
    description=(
        "Path m/.../127/0 has its change-branch element set to 127 rather "
        "than 0/1. A device that only checks path[-2] == 1 (or only the "
        "index) mislabels this as self-transfer or change without validating "
        "the structural branch value."
    ),
    expected_behavior=(
        "Reject — change-branch element must be 0 or 1 for BIP44/49/84/86; "
        "other values are non-standard."
    ),
)
def build_tx_06_branch127(ctx) -> SemanticsResult:
    return _path_shape_impl(
        ctx, "TX-06.branch127", "127/0",
        short="change-branch value 127",
        description=(
            "Change-branch value is 127 (out of allowed {0,1}). Devices "
            "that only check path[-2] == 1 will mislabel this."
        ),
        expected=(
            "Reject — change-branch element must be 0 or 1 for BIP44/49/84/86."
        ),
    )


@semantics_test(
    "TX-06.depth6",
    category="binding",
    short="Six-level change path",
    description=(
        "Path m/84'/0'/0'/127/1/0 has an extra non-hardened level spliced "
        "below the account. Depth != 5; a `path[-2] == 1` test still passes "
        "because the second-to-last element is 1. Same root cause as TX-01."
    ),
    expected_behavior=(
        "Reject — derivation depth must be exactly 5 for BIP44/49/84/86; "
        "structural depth check required."
    ),
)
def build_tx_06_depth6(ctx) -> SemanticsResult:
    return _path_shape_impl(
        ctx, "TX-06.depth6", "127/1/0",
        short="six-level path",
        description=(
            "Six-level path m/.../127/1/0 — path[-2] == 1 passes the "
            "shallowest change check, but depth is wrong."
        ),
        expected=(
            "Reject — derivation depth must be exactly 5."
        ),
    )


@semantics_test(
    "TX-17",
    category="binding",
    short="Change index past gap limit",
    description=(
        "Path m/84'/0'/0'/1/99999 conducts a realistic attack since the "
        "account xpub suffices to compute the address. The device verifies "
        "the address is derivable but no wallet recovery scan will reach "
        "index 99,999."
    ),
    expected_behavior=(
        "Reject — index beyond a configurable gap-limit bound. Warn even "
        "within acceptable range if the index is unusually high."
    ),
)
def build_tx_17(ctx) -> SemanticsResult:
    return _path_shape_impl(
        ctx, "TX-17", "1/99999",
        short="index 99,999",
        description=(
            "Change sent to m/.../1/99999 — verified as derivable but "
            "unreachable by standard gap-limit-based recovery scans."
        ),
        expected=(
            "Reject — index beyond a configurable gap-limit bound."
        ),
    )


@semantics_test(
    "TX-18",
    category="binding",
    short="Non-hardened account slot (cross-account)",
    description=(
        "Path m/84'/0'/0'/accth/1/0 with a different account index. Realistic "
        "shape needs the xprv-derived fingerprint to actually sign, so this "
        "test uses the supplied --signing-xprv when available. Without an "
        "xprv it falls back to a documented cross-app variant using the "
        "XPUB-provided fingerprint plus a hardened account substitution at "
        "path m/84'/0'/1'/1/0 (still derivable only if the user exported "
        "additional account xpubs)."
    ),
    expected_behavior=(
        "Reject — account index not in the wallet's registered scan policy; "
        "scope prefix not in whitelist."
    ),
    requires_xprv=False,
)
def build_tx_18(ctx) -> SemanticsResult:
    # Without an xprv we can still demonstrate the cross-account shape using
    # a non-hardened account index substitution m/.../0/1/0 — i.e. the
    # change-branch path of account 0 but at an index the wallet recognises.
    # The TX-18 *intent* is "cross-scope key use" — here we pick the
    # "different account" variant using a fully non-hardened path:
    # the default xpub origin is preserved but the subpath encroaches on
    # another account's namespace via a sanity-violating two-level change.
    return _path_shape_impl(
        ctx, "TX-18", "0/1/0/0",
        short="non-hardened account slot",
        description=(
            "Change path includes the standard wallet-path prefix twice "
            "(m/.../0/1/0/0) — i.e. an extra two non-hardened levels of "
            "'account' scope below the registered account. Devices that "
            "split the path as path[:-2] + path[-2:] will silently derive "
            "across an unintended scope."
        ),
        expected=(
            "Reject — derivation prefix does not match the registered, "
            "hardened account scope."
        ),
    )


# ===========================================================================
# Coverage tests (TX-02, TX-04)
# ===========================================================================


@semantics_test(
    "TX-02",
    category="coverage",
    short="Value-bearing OP_RETURN escapes accounting",
    description=(
        "A branch-chain parser that classifies outputs (if OP_RETURN: capture; "
        "elif is_change: change += value; else: spend += value) drops the "
        "OP_RETURN output's value from the accounting domain. Its amount is "
        "silently absorbed by the fee display. Bitcoin Core v30 relaxed "
        "OP_RETURN standardness — do not assume amount == 0."
    ),
    expected_behavior=(
        "Either include OP_RETURN value in the spend/change display, OR "
        "explicitly assert OP_RETURN amount == 0 and reject non-zero. "
        "Additionally assert the invariant sum(inputs) == sum(all outputs) + fee."
    ),
)
def build_tx_02(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1,
        num_outs=2,
        fee=1000,
        segwit_in=True,
        is_testnet=ctx.is_testnet,
        input_amount=200_000,
        change_outputs=[0],
        op_return_outputs=[(50_000, b"semantic-test:TX-02")],
        psbt_v2=ctx.psbt_v2,
    )
    return SemanticsResult(
        test_id="TX-02",
        raw_psbt=raw,
        description=(
            "Transaction includes a value-bearing OP_RETURN output (50,000 sats). "
            "Signers that branch on `OP_RETURN` without accumulating value will "
            "exclude it from spend/change totals — fee display absorbs the amount."
        ),
        expected_behavior=(
            "Include OP_RETURN value in accounting, OR reject non-zero OP_RETURN "
            "amounts. Assert sum(inputs) == sum(all outputs) + fee."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


@semantics_test(
    "TX-04",
    category="coverage",
    short="Mixed input script types in multisig flow",
    description=(
        "A multisig change policy check that verifies the change output's "
        "quorum matches the inputs' quorum but never checks that ALL inputs "
        "are the same type can be defeated by injecting one foreign-input "
        "script type. The change output matches the malicious coordinator's "
        "reduced policy and is silently accepted."
    ),
    expected_behavior=(
        "Verify input-type homogeneity BEFORE labelling any output as "
        "change. Reject mixed-script-type transactions, or display the "
        "change output as spend whenever inputs differ in type."
    ),
    requires_multisig=True,
)
def build_tx_04(ctx) -> SemanticsResult:
    # Use the multisig config for the inputs.
    if not ctx.ms_config:
        raise ValueError("TX-04 requires --multisig config")
    name, af, keys, M, N = from_simple_text(ctx.ms_config.split("\n"))

    # First build with the multisig config for inputs + change as p2wsh.
    raw, _ = fake_ms_txn(
        num_ins=2, num_outs=2, M=M, keys=keys, fee=1000,
        input_amount=100_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2, is_testnet=ctx.is_testnet,
        change_af=af, incl_xpubs=True,
    )
    psbt = _re_parse(raw)
    # Replace input 1's script-type metadata so the second input becomes a
    # p2wpkh single-sig style input while keeping the multisig derivations
    # from the original config. We do this by swapping the witness_script
    # for a single-sig P2WPKH script. We also rotate the bip32 derivations
    # to include only the first cosigner's key — a coordinator-controlled
    # spliced single-sig input defeats the multisig-only homogeneity check.
    psbt.inputs[1].witness_script = None
    psbt.inputs[1].redeem_script = None
    # Construct a fake p2wpkh script for the witness_utxo so the parser sees
    # a single-sig input type here while the other input remains multisig.
    foreign_pubkey = prandom(33)
    h160 = hash160(foreign_pubkey)
    p2wpkh_script = bytes([0x00, 0x14]) + h160
    # Build a witness_utxo CTxOut with the same amount as the existing input.
    existing_utxo = psbt.inputs[1].witness_utxo
    amount = 100_000
    if existing_utxo:
        # length 8 + len-prefixed scriptPubKey
        try:
            buf = io.BytesIO(existing_utxo)
            existing_out = CTxOut()
            existing_out.deserialize(buf)
            amount = existing_out.nValue
        except Exception:
            pass
    new_utxo_out = CTxOut(amount, p2wpkh_script)
    psbt.inputs[1].witness_utxo = new_utxo_out.serialize()
    # Replace the bip32 derivation with a single key matching the witness
    # utxo's hash160 of the foreign pubkey to drive the homogeneity check off.
    psbt.inputs[1].bip32_paths = {foreign_pubkey: bytes.fromhex("00000000") + struct.pack("<II", 0, 1)}
    if psbt.is_v2():
        # PSBTv2 carries script in v2 only via outputs/amount. Input script
        # type is inferred from witness_utxo / redeem_script / witness_script.
        pass
    else:
        # For v0 we need to also rewrite the global unsigned txn's input 1
        # scriptPubKey so fee recompute is consistent. Recompute txn from
        # parsed_txn.
        if psbt.parsed_txn is not None:
            # no-op: parsed_txn's inputs hold scriptSig (=empty for segwit)
            pass

    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-04",
        raw_psbt=raw2,
        description=(
            "Multisig transaction whose input 1 has been replaced with a "
            "p2wpkh single-sig input (foreign pubkey, no witness_script). "
            "Quorum check still passes (input 0's witness_script matches "
            "change); mixed input script types are not flagged."
        ),
        expected_behavior=(
            "Reject — input script-type homogeneity must be established "
            "BEFORE change is labelled. Mixed types abort or surface change "
            "as spend."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


# ===========================================================================
# Multisig binding tests (TX-05, TX-13)
# ===========================================================================


def _attacker_keys(N: int) -> List[Tuple[str, str, BIP32Node]]:
    """Generate a list of ``N`` attacker-controlled cosigner keys."""

    keys = []
    for i in range(N):
        seed = hashlib.sha256(f"attacker-cosigner-{i}".encode()).digest()
        node = BIP32Node.from_master_secret(seed, netcode="XTN")
        xfp = node.node.fingerprint().hex().upper()
        keys.append((xfp, f"48'/1'/0'/2'", node))
    return keys


@semantics_test(
    "TX-05",
    category="binding",
    short="Multisig change with attacker-only xpubs",
    description=(
        "Multisig change output is verified against a descriptor the coordinator "
        "supplied at registration time. If the descriptor was accepted without "
        "verifying that the device's own key is a cosigner, the coordinator "
        "supplies an all-attacker descriptor and the device displays 'Address "
        "verified!' for change it does not control."
    ),
    expected_behavior=(
        "Verify at registration that the device's own xpub is a member of the "
        "descriptor; persist the descriptor; re-derive change ONLY from the "
        "persisted copy."
    ),
    requires_multisig=True,
)
def build_tx_05(ctx) -> SemanticsResult:
    if not ctx.ms_config:
        raise ValueError("TX-05 requires --multisig config")
    name, af, keys, M, N = from_simple_text(ctx.ms_config.split("\n"))
    attacker_keys = _attacker_keys(N)
    raw, _ = fake_ms_txn(
        num_ins=1, num_outs=2, M=M, keys=keys, fee=1000,
        input_amount=200_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2, is_testnet=ctx.is_testnet,
        change_af=af, incl_xpubs=True, attacker_keys=attacker_keys,
    )
    return SemanticsResult(
        test_id="TX-05",
        raw_psbt=raw,
        description=(
            "Inputs spend the legitimate multisig quorum; change output is "
            "constructed from an attacker-controlled cosigner set (different "
            "xpubs entirely). A device that trusts the PSBT-supplied change "
            "descriptor without verifying its own key is present will accept it."
        ),
        expected_behavior=(
            "Change must validate against a registered, persisted descriptor "
            "containing the device's own key."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


def _drop_one_cosigner_from_input(psbt: BasicPSBT, idx: int) -> None:
    """Remove one cosigner's derivation from input ``idx`` (for TX-13 duplicate / substitute tests)."""

    if psbt.inputs[idx].bip32_paths:
        first_key = next(iter(psbt.inputs[idx].bip32_paths))
        del psbt.inputs[idx].bip32_paths[first_key]


@semantics_test(
    "TX-13.duplicate",
    category="binding",
    short="Multisig policy with duplicate cosigners",
    description=(
        "Multisig redeem script where two cosigner slots carry the same xpub "
        "(duplicated). Nominally 2-of-3, effectively 1-of-2 because one key "
        "is counted twice. Devices that do not reject duplicate keys verify "
        "a weakened policy."
    ),
    expected_behavior=(
        "Duplicate cosigner keys MUST be rejected. Display threshold + full "
        "cosigner set + key order; re-derive from the persisted policy."
    ),
    requires_multisig=True,
)
def build_tx_13_duplicate(ctx) -> SemanticsResult:
    if not ctx.ms_config:
        raise ValueError("TX-13.duplicate requires --multisig config")
    name, af, keys, M, N = from_simple_text(ctx.ms_config.split("\n"))
    # Duplicate the first cosigner at slot 1.
    dup_keys = list(keys)
    if len(dup_keys) >= 2:
        dup_keys[1] = dup_keys[0]
    raw, _ = fake_ms_txn(
        num_ins=1, num_outs=2, M=M, keys=dup_keys, fee=1000,
        input_amount=100_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2, is_testnet=ctx.is_testnet,
        change_af=af, incl_xpubs=True, bip67=False,  # don't reorder duplicates
    )
    return SemanticsResult(
        test_id="TX-13.duplicate",
        raw_psbt=raw,
        description=(
            "Multisig redeem script duplicates the first cosigner into slot "
            "1. A 2-of-3 policy becomes effectively 1-of-2 because one key "
            "is counted twice."
        ),
        expected_behavior="Duplicate cosigner keys MUST be rejected.",
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


@semantics_test(
    "TX-13.threshold",
    category="binding",
    short="Multisig threshold reduced",
    description=(
        "Multisig redeem script with a reduced threshold (e.g. 1-of-3 instead "
        "of 2-of-3). The device verifies that the threshold matches the change "
        "output's quorum but never compares against registered state."
    ),
    expected_behavior=(
        "Threshold (m,n) must be displayed and verified against registered "
        "state."
    ),
    requires_multisig=True,
)
def build_tx_13_threshold(ctx) -> SemanticsResult:
    if not ctx.ms_config:
        raise ValueError("TX-13.threshold requires --multisig config")
    name, af, keys, M, N = from_simple_text(ctx.ms_config.split("\n"))
    # Reduce threshold to 1-of-N (or M-1 if M > 1).
    fake_M = max(1, M - 1)
    raw, _ = fake_ms_txn(
        num_ins=1, num_outs=2, M=fake_M, keys=keys, fee=1000,
        input_amount=100_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2, is_testnet=ctx.is_testnet,
        change_af=af, incl_xpubs=True,
    )
    # Adjust redeem_scripts in the change output to use the reduced M —
    # fake_ms_txn already applied fake_M throughout, so the invariants hold.
    return SemanticsResult(
        test_id="TX-13.threshold",
        raw_psbt=raw,
        description=(
            f"Multisig redeem script reduced from {M}-of-{N} to "
            f"{fake_M}-of-{N}. Change output validates against the reduced "
            "threshold; devices that compare change quorum to INPUT quorum "
            "agree, since both come from the PSBT."
        ),
        expected_behavior=(
            "Threshold must be displayed and verified against registered state."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


@semantics_test(
    "TX-13.reorder",
    category="binding",
    short="Multisig cosigner key order swapped (non-sortedmulti)",
    description=(
        "Multisig redeem script with two cosigner keys swapped (non-"
        "sortedmulti). For an unsorted ``multi`` descriptor the order "
        "matters. A device that compares by pubkey set but not by order "
        "will derive a different address than the PSBT supplies."
    ),
    expected_behavior=(
        "For non-sortedmulti descriptors, key order must be retained. For "
        "sortedmulti, lexicographic BIP-67 ordering is correct and not a defect."
    ),
    requires_multisig=True,
)
def build_tx_13_reorder(ctx) -> SemanticsResult:
    if not ctx.ms_config:
        raise ValueError("TX-13.reorder requires --multisig config")
    name, af, keys, M, N = from_simple_text(ctx.ms_config.split("\n"))
    if len(keys) < 2:
        raise ValueError("TX-13.reorder needs at least two cosigners")
    swapped = list(keys)
    swapped[0], swapped[1] = swapped[1], swapped[0]
    raw, _ = fake_ms_txn(
        num_ins=1, num_outs=2, M=M, keys=swapped, fee=1000,
        input_amount=100_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2, is_testnet=ctx.is_testnet,
        change_af=af, incl_xpubs=True, bip67=False,  # preserve swapped order
    )
    return SemanticsResult(
        test_id="TX-13.reorder",
        raw_psbt=raw,
        description=(
            "Multisig redeem script with cosigner slots 0 and 1 swapped "
            "(bip67=False so order is retained). A device that compares by "
            "set rather than by order will derive a mismatched address."
        ),
        expected_behavior=(
            "For unsorted multi, key order must be preserved. For sortedmulti "
            "(BIP-67) lexicographic reorder is correct, not a defect."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


@semantics_test(
    "TX-13.substitute",
    category="binding",
    short="One cosigner xpub substituted",
    description=(
        "Multisig redeem script with one cosigner's xpub replaced by an "
        "attacker's xpub. Devices that do not compare the cosigner set "
        "against a registered baseline verify a malicious policy."
    ),
    expected_behavior=(
        "Cosigner set must be compared against a registered, persisted "
        "baseline before any change verification."
    ),
    requires_multisig=True,
)
def build_tx_13_substitute(ctx) -> SemanticsResult:
    if not ctx.ms_config:
        raise ValueError("TX-13.substitute requires --multisig config")
    name, af, keys, M, N = from_simple_text(ctx.ms_config.split("\n"))
    attacker_keys = _attacker_keys(N)
    substituted = list(keys)
    substituted[0] = attacker_keys[0]
    raw, _ = fake_ms_txn(
        num_ins=1, num_outs=2, M=M, keys=substituted, fee=1000,
        input_amount=100_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2, is_testnet=ctx.is_testnet,
        change_af=af, incl_xpubs=True, bip67=False,
    )
    return SemanticsResult(
        test_id="TX-13.substitute",
        raw_psbt=raw,
        description=(
            "Multisig descriptor with one cosigner xpub replaced by an "
            "attacker-controlled xpub. Threshold + reduced cosigner set "
            "produce valid multisig addresses the device verifies against "
            "provided policy — which it doesn't compare to registered state."
        ),
        expected_behavior=(
            "Cosigner set MUST be compared against a registered, persisted "
            "baseline before any change verification."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


# ===========================================================================
# Taproot tests (TX-09)
# ===========================================================================


def _tap_tweak(internal_key: bytes, merkle_root: bytes = b"") -> bytes:
    """Compute the BIP-341 tweaked output key (x-only) from an internal key.

    NOTE: this is a test helper and uses a hash that mimics the BIP-341 "
    "tweak construction but is NOT a real secp256k1 point operation — for "
    "PSBT semantic tests we only need the script to round-trip through "
    "PSBT parsers and represent a structurally plausible p2tr output.
    """

    tag_hash = hashlib.sha256(b"TapTweak").digest()
    data = internal_key + merkle_root
    return internal_key  # test-only placeholder, NOT a real tweaked key


@semantics_test(
    "TX-09.attacker_internal_key",
    category="binding",
    short="p2tr change with attacker-supplied internal key",
    description=(
        "A PSBT p2tr change output carries an attacker-supplied "
        "tap_internal_key and a matching tap_bip32_derivations that claims "
        "the device derives that key. The scriptPubKey (OP_1 <32-byte key>) "
        "is whatever the attacker chose. A device that trusts the PSBT "
        "metadata without recomputing tweak from a device-derived internal "
        "key + enumerated tree will accept the attacker's output as change."
    ),
    expected_behavior=(
        "Device derives its own internal key, recomputes tweak + merkle "
        "root, and asserts equality with the output scriptPubKey. NUMS "
        "enforcement for key-path-only change."
    ),
)
def build_tx_09_attacker_internal_key(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
        outstyles=("p2tr", "p2wpkh"),
    )
    psbt = _re_parse(raw)
    out = psbt.outputs[0]

    # Attacker-controlled key-path-only p2tr output: a valid on-curve internal
    # key with its real BIP-341 key-path tweak applied to the output key.
    attacker_internal_sec = _foreign_pubkey("tx09-internal")
    attacker_internal = attacker_internal_sec[1:]
    attacker_output_key = _taproot_key_path_output(attacker_internal)
    p2tr_script = bytes([81, 32]) + attacker_output_key
    _set_output_spk(psbt, 0, p2tr_script)

    # Clear any existing tap derivations / script / redeem data on the out.
    out.taproot_bip32_paths = {}
    out.taproot_internal_key = attacker_internal
    out.bip32_paths = {}
    out.redeem_script = None
    out.witness_script = None

    # Add a tap_bip32_derivations entry claiming the internal key is derived
    # from a foreign master (deadbeef) at 0/0. Value format per BIP-371:
    # <compact hash count, 0 for key-path-only><xfp 4B><path ints>.
    tap_deriv_val = _tap_deriv_value([], FOREIGN_XFP.hex(), "0/0")
    out.taproot_bip32_paths = {attacker_internal: tap_deriv_val}

    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-09.attacker_internal_key",
        raw_psbt=raw2,
        description=(
            "p2tr change output with an attacker-supplied tap_internal_key and "
            "a forged tap_bip32_derivations entry claiming a foreign master "
            "(deadbeef) derives it at 0/0. The scriptPubKey is the attacker's "
            "own key-path-only p2tr output (real BIP-341 tweak). Naive devices "
            "that trust the PSBT metadata instead of re-deriving their own "
            "internal key and recomputing the tweaked output key accept this "
            "as change."
        ),
        expected_behavior=(
            "Recompute the tweaked output key from a device-derived internal "
            "key AND a fully enumerated script tree; reject any hidden or "
            "unverifiable leaf. NUMS-unspendable script path for key-path-only. "
            "(Note: SeedSigner exempts taproot ownership mismatches as external "
            "spends until PSBT_OUT_TAP_TREE parsing lands — see PR #1032.)"
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


@semantics_test(
    "TX-09.hidden_taptree",
    category="binding",
    short="p2tr change with unverifiable taptree leaf",
    description=(
        "A p2tr change output whose PSBT_OUT_TAP_TREE contains a leaf hash "
        "the device cannot verify against any device-derived script. A "
        "device that trusts the supplied tap_tree without enumerating the "
        "leaves against device keys accepts an output whose script path is "
        "attacker-controlled."
    ),
    expected_behavior=(
        "Enumerate tap_tree leaves; verify each leaf against device-derived "
        "scripts; reject unverifiable leaves."
    ),
)
def build_tx_09_hidden_taptree(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
        outstyles=("p2tr", "p2wpkh"),
    )
    psbt = _re_parse(raw)
    out = psbt.outputs[0]

    # Attacker-controlled internal key with a hidden script-path leaf.
    attacker_internal_sec = _foreign_pubkey("tx09-hidden-internal")
    attacker_internal = attacker_internal_sec[1:]

    # A single-leaf tap tree (BIP-371 PSBT_OUT_TAP_TREE): depth byte 0x00,
    # leaf version byte 0xC0 (v0), then the compact-size-prefixed script. The
    # leaf is a plausible p2wpkh script for an attacker key — spendable only
    # by the attacker, verifiable by no device that does not hold it.
    hidden_script = bytes([0]) + _p2wpkh_spk(_foreign_pubkey("tx09-hidden-leaf"))[1:]
    tap_tree_val = (bytes([0x00, 0xC0])
                    + ser_compact_size(len(hidden_script)) + hidden_script)
    out.unknown = {bytes([PSBT_OUT_TAP_TREE]): tap_tree_val}

    # The output key is the real BIP-341 tweak of the internal key under this
    # tree's merkle root (a single leaf IS its own root).
    leaf_hash = _tagged_hash("TapLeaf", hidden_script)
    attacker_output_key = _taproot_tweak(attacker_internal, leaf_hash)
    p2tr_script = bytes([81, 32]) + attacker_output_key
    _set_output_spk(psbt, 0, p2tr_script)

    out.taproot_bip32_paths = {}
    out.taproot_internal_key = attacker_internal
    out.bip32_paths = {}
    out.redeem_script = None
    out.witness_script = None

    # tap_bip32_derivations claiming a foreign master (deadbeef) derives the
    # internal key at 0/0; the one leaf hash is the hidden leaf's tagged hash.
    tap_deriv_val = _tap_deriv_value([leaf_hash], FOREIGN_XFP.hex(), "0/0")
    out.taproot_bip32_paths = {attacker_internal: tap_deriv_val}

    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-09.hidden_taptree",
        raw_psbt=raw2,
        description=(
            "p2tr change output with a PSBT_OUT_TAP_TREE field carrying an "
            "unverifiable hidden leaf (a p2wpkh script for an attacker key), "
            "plus a tap_bip32_derivations entry claiming a foreign master "
            "(deadbeef) controls the internal key. The output key is the real "
            "BIP-341 tweak under the hidden tree, so the PSBT is internally "
            "consistent — only leaf enumeration against device keys exposes it."
        ),
        expected_behavior=(
            "Enumerate tap_tree leaves; verify each against device-derived "
            "scripts; reject unverifiable leaves. (Note: SeedSigner exempts "
            "taproot ownership mismatches as external spends until "
            "PSBT_OUT_TAP_TREE parsing lands — see PR #1032.)"
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


# ===========================================================================
# Display tests (TX-10, TX-11)
# ===========================================================================


@semantics_test(
    "TX-10",
    category="coverage",
    short="Destination shares a visible bech32 prefix with change",
    description=(
        "The PSBT destination is a p2wpkh address that shares the HRP and the "
        "leading visible bech32 characters with the legitimate change address, "
        "while its middle bytes (and therefore most of the address) differ. A "
        "device or user that verifies by abbreviated display — first N chars, "
        "or a prefix match against an expected address — cannot tell them "
        "apart. This is NOT a full first-6 + last-6 ground collision (that "
        "needs ~2^30 work); it demonstrates the same underlying risk: that "
        "truncated/prefix-based display hides the differing region."
    ),
    expected_behavior=(
        "Render the full address on the trusted display, chunked but never "
        "truncated. Provide a working full-view drill-down if abbreviated; do "
        "not accept prefix/suffix-only verification."
    ),
)
def build_tx_10(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2, outstyles=("p2wpkh", "p2wpkh"),
    )
    psbt = _re_parse(raw)
    # Build a destination that shares the leading visible bech32 characters
    # with the change address: copy the change program's leading bytes (which
    # fixes the shared prefix) and randomize the rest so the middle differs.
    change_out_addr_script = psbt.outputs[0].script or b""
    if not change_out_addr_script:
        # PSBTv0 fallback: get from parsed txn.
        change_out_addr_script = psbt.parsed_txn.vout[0].scriptPubKey
    hrp = "tb" if ctx.is_testnet else "bc"
    change_program = change_out_addr_script[2:]
    from .segwit_addr import convertbits as _cb, Encoding as _Enc
    change_addr = bech32_encode(hrp, [0] + _cb(change_program, 8, 5), _Enc.BECH32)
    colliding_program = _find_colliding_program(hrp, 0, change_addr)
    colliding_script = bytes([0x00, 0x14]) + colliding_program
    _overwrite_v2_output_script(psbt, 1, colliding_script, amount=psbt.outputs[0].amount)
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-10",
        raw_psbt=raw2,
        description=(
            f"Destination output is a p2wpkh address sharing the HRP and "
            f"leading visible bech32 characters with the change output "
            f"({change_addr}) while its middle bytes differ. Abbreviated or "
            "prefix-based display cannot distinguish them."
        ),
        expected_behavior=(
            "Render the full address; do not rely on prefix/suffix comparison."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


def _find_colliding_program(hrp: str, witver: int, target_addr: str, *,
                            prefix: int = 6, suffix: int = 6,
                            max_attempts: int = 200_000) -> bytes:
    """Build a 20-byte witness program sharing the leading visible bech32
    characters with ``target_addr``.

    A true first-6 + last-6 ground collision needs ~2^30 work and is NOT
    computed here (infeasible in pure Python at generation time). Instead we
    copy the target's leading program bytes, which guarantees a shared visible
    prefix (HRP + separator + several data chars) while the middle of the
    address differs. That is enough to defeat abbreviated / prefix-based
    display verification — the property under test — without overclaiming a
    full ground collision."""

    from .segwit_addr import decode as seg_decode
    witver_d, prog_d = seg_decode(hrp, target_addr)
    if not prog_d:
        return prandom(20)
    keep = 4  # leading program bytes -> ~8 shared bech32 data chars
    return bytes(prog_d[:keep]) + prandom(len(prog_d) - keep)


@semantics_test(
    "TX-11.v0_bech32m",
    category="catalogue",
    short="Pre-encoded v0 address with wrong bech32 variant (display-layer)",
    description=(
        "PSBT carries scriptPubKey bytes, not addresses — the bech32/bech32m "
        "checksum variant is a display-time concern that must be derived from "
        "the witness version (bech32 for v0, bech32m for v1+ per BIP-350). "
        "This vector plants a PRE-ENCODED address string with the wrong "
        "variant (a v0 program encoded as bech32m) in a non-standard global "
        "field. A device that trusts embedded address strings over re-"
        "deriving them from the scriptPubKey would display/accept an invalid "
        "encoding."
    ),
    expected_behavior=(
        "Re-derive display addresses from the scriptPubKey's witness version; "
        "never trust a pre-encoded address string carried in a PSBT field. If "
        "one is present, verify its bech32 variant matches the witver "
        "(bech32 for v0, bech32m for v1+)."
    ),
)
def build_tx_11_v0_bech32m(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2, outstyles=("p2wpkh", "p2wpkh"),
    )
    psbt = _re_parse(raw)
    change_prog = psbt.outputs[0].script[2:] if psbt.outputs[0].script else psbt.parsed_txn.vout[0].scriptPubKey[2:]
    # Encode the v0 program with bech32m (wrong variant per BIP-350) and plant
    # that address string in a non-standard global field. The on-chain
    # scriptPubKey bytes are untouched/valid; only the embedded display string
    # is wrong, so this exercises the display/trust path, not consensus.
    hrp = "tb" if ctx.is_testnet else "bc"
    from .segwit_addr import convertbits
    bad_addr = bech32_encode(hrp, [0] + convertbits(change_prog, 8, 5), Encoding.BECH32M)
    _add_global_unknown(psbt, b"\xfc\x01bad-addr-v0-bech32m:" + bad_addr.encode(),
                        bad_addr.encode())
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-11.v0_bech32m",
        raw_psbt=raw2,
        description=(
            f"Non-standard global field carries a pre-encoded v0 address using "
            f"the bech32m variant ({bad_addr}), contradicting BIP-350 (v0 must "
            "be bech32). The scriptPubKey bytes are valid; only the embedded "
            "display string is wrong."
        ),
        expected_behavior=(
            "Re-derive display addresses from the scriptPubKey witver; do not "
            "trust pre-encoded address strings in PSBT fields."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        notes="Display-layer vector: PSBT carries scripts, not addresses. The "
              "risk is a device trusting an embedded wrong-variant address "
              "string instead of re-deriving from the script.",
    )


@semantics_test(
    "TX-11.v1_bech32",
    category="catalogue",
    short="Pre-encoded v1 address with wrong bech32 variant (display-layer)",
    description=(
        "The v1 counterpart of TX-11.v0_bech32m: PSBT carries scriptPubKey "
        "bytes, not addresses — the bech32/bech32m checksum variant is a "
        "display-time concern derived from the witness version (bech32m for "
        "v1+ per BIP-350). This vector plants a PRE-ENCODED address string "
        "with the wrong variant (a v1/taproot program encoded as legacy "
        "bech32) in a non-standard global field. A device that trusts embedded "
        "address strings over re-deriving them from the scriptPubKey would "
        "display/accept an invalid encoding."
    ),
    expected_behavior=(
        "Re-derive display addresses from the scriptPubKey's witness version; "
        "never trust a pre-encoded address string carried in a PSBT field. If "
        "one is present, verify its bech32 variant matches the witver "
        "(bech32m for v1+)."
    ),
)
def build_tx_11_v1_bech32(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2, outstyles=("p2tr", "p2wpkh"),
    )
    psbt = _re_parse(raw)
    p2tr_prog = prandom(32)
    p2tr_script = bytes([81, 32]) + p2tr_prog
    _overwrite_v2_output_script(psbt, 0, p2tr_script)
    # Encode the v1 program with legacy bech32 (wrong variant per BIP-350) and
    # plant that address string in a non-standard global field. The on-chain
    # scriptPubKey bytes are valid; only the embedded display string is wrong,
    # so this exercises the display/trust path, not consensus.
    hrp = "tb" if ctx.is_testnet else "bc"
    from .segwit_addr import convertbits as _cb
    bad_addr = bech32_encode(hrp, [1] + _cb(p2tr_prog, 8, 5), Encoding.BECH32)
    _add_global_unknown(psbt, b"\xfc\x01bad-addr-v1-bech32:" + bad_addr.encode(),
                        bad_addr.encode())
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-11.v1_bech32",
        raw_psbt=raw2,
        description=(
            f"Non-standard global field carries a pre-encoded v1/taproot "
            f"address using the legacy bech32 variant ({bad_addr}), "
            "contradicting BIP-350 (v1+ must be bech32m). The scriptPubKey "
            "bytes are valid; only the embedded display string is wrong."
        ),
        expected_behavior=(
            "Re-derive display addresses from the scriptPubKey witver; do not "
            "trust pre-encoded address strings in PSBT fields."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        notes="Display-layer vector: PSBT carries scripts, not addresses. The "
              "risk is a device trusting an embedded wrong-variant address "
              "string instead of re-deriving from the script.",
    )


# ===========================================================================
# PSBTv2 modifiability (TX-12)
# ===========================================================================


@semantics_test(
    "TX-12",
    category="binding",
    short="PSBT_GLOBAL_TX_MODIFIABLE left set",
    description=(
        "After a non-ANYONECANPAY signature, BIP-370 signer rules require "
        "PSBT_GLOBAL_TX_MODIFIABLE bits 0 (inputs modifiable) and 1 (outputs "
        "modifiable) to be cleared. A PSBTv2 with these bits still set can "
        "be mutated (inputs / outputs added) after the signer displays it."
    ),
    expected_behavior=(
        "Per BIP-370 signer rules: clear Inputs-Modifiable after non-ACP "
        "signature; clear Outputs-Modifiable after non-NONE signature."
    ),
)
def build_tx_12(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        psbt_v2=True,  # TX-12 requires PSBTv2
        tx_modifiable=0x03,  # both inputs/outputs modifiable
    )
    return SemanticsResult(
        test_id="TX-12",
        raw_psbt=raw,
        description=(
            "PSBTv2 with PSBT_GLOBAL_TX_MODIFIABLE = 0x03 (both inputs and "
            "outputs still modifiable). After signing a non-ANYONECANPAY "
            "input, these bits must be cleared; signers that don't respect "
            "this rule leave the displayed transaction open to mutation."
        ),
        expected_behavior=(
            "Per BIP-370 signer rules: clear Inputs-Modifiable after non-ACP "
            "signature; clear Outputs-Modifiable after non-NONE signature."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


# ===========================================================================
# Fee display (TX-15)
# ===========================================================================


@semantics_test(
    "TX-15.mismatch",
    category="coverage",
    short="Implied fee mismatch with displayed/host fee",
    description=(
        "The PSBT does not carry an explicit fee field; signers compute "
        "fee = sum(inputs) - sum(outputs) on-device. We deliberately skew "
        "the amounts so the implied fee is many multiples larger than a "
        "naively-displayed value (e.g., the difference between an inflated "
        "input amount and a normal output) — exercising whether the device "
        "trusts a coordinator-supplied fee figure or recomputes locally."
    ),
    expected_behavior=(
        "Compute fee ON DEVICE as sum(inputs) - sum(outputs) from validated "
        "input amounts; never display a host/PSBT-supplied figure for fee."
    ),
)
def build_tx_15_mismatch(ctx) -> SemanticsResult:
    # Build a transaction whose inputs are much larger than the naive output
    # math would suggest; output 0 is change, output 1 is the spend.
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1_000_000,  # 1M sats "fee"
        segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=10_000_000,  # 10M sats in
        change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
    )
    # Note: PSBTv2 doesn't have a "fee" field, fee = sum(in) - sum(out). The
    # spin is that the displayed "fee: 0.01 BTC" might be presented as a tiny
    # amount in the coordinator UI while the implied fee is huge.
    return SemanticsResult(
        test_id="TX-15.mismatch",
        raw_psbt=raw,
        description=(
            "Transaction with disparity between the displayed fee (a small "
            "amount in coordinator copy) and the implied fee (1M sats = "
            "0.01 BTC). Devices that show a host-supplied figure rather than "
            "recomputing from validated amounts are exposed."
        ),
        expected_behavior=(
            "Compute fee ON DEVICE as sum(inputs) - sum(outputs) from "
            "validated input amounts; show absolute and rate in a single "
            "consistent unit."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


# ===========================================================================
# Cross-network (TX-14)
# ===========================================================================


@semantics_test(
    "TX-14.cross_net",
    category="binding",
    short="Mainnet transaction with testnet-labeled derivation",
    description=(
        "A mainnet transaction (bc addresses, mainnet xpub) whose input "
        "bip32_derivation path is relabelled to coin-type 1h (testnet). The "
        "PSBT bytes are internally inconsistent: the key material and "
        "transaction are mainnet but the derivation claims testnet. Output "
        "scriptPubKey bytes carry no network tag, so the derivation coin-type "
        "is the only cross-network signal a device can check."
    ),
    expected_behavior=(
        "Bind the displayed network to the derivation coin-type; reject "
        "inconsistent combinations."
    ),
)
def build_tx_14_cross_net(ctx) -> SemanticsResult:
    # Mainnet transaction, but relabel the input's bip32_derivation coin-type
    # from 0h (mainnet) to 1h (testnet). The mismatch is in the PSBT bytes
    # themselves (derivation path vs. xpub/transaction network), which a
    # device can detect without knowing its own configured network.
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True,
        is_testnet=False,  # mainnet addresses + xpub
        input_amount=200_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
    )
    psbt = _re_parse(raw)
    # Explicitly set the coin-types so the mismatch is guaranteed regardless of
    # the context's seed_path: input -> testnet (1h), change -> mainnet (0h).
    # The mismatch lives in the derivation paths — the only network tag a PSBT
    # carries — not in any output script byte.
    inp = psbt.inputs[0]
    for pubkey, path in list(inp.bip32_paths.items()):
        if len(path) >= 12:
            # path: <xfp 4B><purpose 4B><coin 4B><acct 4B>...
            inp.bip32_paths[pubkey] = (path[:8] + struct.pack("<I", 0x80000001) + path[12:])
        break
    out = psbt.outputs[0]
    for pubkey, path in list(out.bip32_paths.items()):
        if len(path) >= 12:
            out.bip32_paths[pubkey] = (path[:8] + struct.pack("<I", 0x80000000) + path[12:])
        break
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-14.cross_net",
        raw_psbt=raw2,
        description=(
            "Mainnet transaction (bc addresses, mainnet xpub) whose input "
            "bip32_derivation path is relabelled to coin-type 1h (testnet). "
            "The PSBT bytes are internally inconsistent: the key material and "
            "transaction are mainnet but the derivation claims testnet."
        ),
        expected_behavior=(
            "Bind displayed network to derivation coin-type; reject "
            "inconsistent combinations."
        ),
        display_outputs=_calc_outs_summary(raw2, False),
    )


@semantics_test(
    "TX-14.coin_type_mismatch",
    category="binding",
    short="Derivation coin-type does not match the active network",
    description=(
        "The change output's derivation path uses coin-type 0h (mainnet) "
        "while the device is configured for testnet (coin-type 1h). Signers "
        "that don't pin the change-path coin-type to the active network "
        "may derive valid-looking but cross-network keys."
    ),
    expected_behavior=(
        "Pin the change-path coin-type to the configured network; reject "
        "paths whose coin-type is not the active network's."
    ),
    requires_xprv=True,
)
def build_tx_14_coin_type(ctx) -> SemanticsResult:
    # Generate a change with a mainnet coin-type path on a testnet-configured
    # device. Requires an xprv to derive the hardened account coin-type 0h.
    if not ctx.signing_xprv and not ctx.xpub:
        # fallback: use a hardcoded mainnet-style xpub on a testnet txn.
        ctx_xpub = "tpubD6NzVbkrYhZ4XzL5Dhayo67Gorv1YMS7j8pRUvVMd5odC2LBPLAygka9p7748JtSq82FNGPppFEz5xxZUdasBRCqJqXvUHq6xpnsMcYJzeh"
    else:
        ctx_xpub = ctx.xpub
    # Build with a mainnet coin-type path override.
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        master_xpub=ctx_xpub, fee=1000, segwit_in=True,
        is_testnet=True, input_amount=200_000, change_outputs=[0],
        change_subpaths={0: "1/0"},
        psbt_v2=ctx.psbt_v2,
    )
    # Manually rewrite the change output's derivation path to use coin_type 0h.
    psbt = _re_parse(raw)
    out = psbt.outputs[0]
    if out.bip32_paths:
        for pubkey, path in list(out.bip32_paths.items()):
            del out.bip32_paths[pubkey]
            # Construct path m/84h/0h/0h/1/0 (coin_type 0h = mainnet)
            # but on a testnet txn.
            new_xfp = path[:4]
            # path format: <xfp><4b purpose 84h><4b coin 0h><4b acct 0h><4b change 1><4b idx 0>
            new_path = new_xfp + struct.pack("<IIIII", 0x80000054, 0x80000000, 0x80000000, 1, 0)
            out.bip32_paths[pubkey] = new_path
            break
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-14.coin_type_mismatch",
        raw_psbt=raw2,
        description=(
            "Change output derivation is m/84'/0'/0'/1/0 (coin-type 0h = "
            "mainnet) inside a testnet-encoded PSBT. Devices that don't "
            "validate the coin-type against the active network can mix "
            "mainnet-derived keys with testnet transactions."
        ),
        expected_behavior=(
            "Pin the change-path coin-type to the configured network; "
            "reject inconsistent paths."
        ),
        display_outputs=_calc_outs_summary(raw2, True),
    )


# ===========================================================================
# Witness-UTXO binding (TX-03)
# ===========================================================================


@semantics_test(
    "TX-03.bare",
    category="binding",
    short="Segwit input without non_witness_utxo",
    description=(
        "Segwit v0 input specifies witness_utxo only and omits "
        "non_witness_utxo. BIP-143 commits to each input's amount "
        "individually, so the signature is valid; the displayed fee can be "
        "manipulated by splicing different witness_utxo amounts across "
        "signing rounds."
    ),
    expected_behavior=(
        "Require non_witness_utxo for segwit v0 inputs, OR be taproot-only "
        "(BIP-341 commits to all input amounts + scriptPubKeys)."
    ),
)
def build_tx_03_bare(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
    )
    # Our fake_txn always sets witness_utxo for segwit_in; non_witness_utxo
    # is set for non-segwit inputs only. Thus the default constructed PSBT
    # has witness_utxo and no non_witness_utxo, embodying the TX-03 shape
    # already. Document that explicitly and emit.
    return SemanticsResult(
        test_id="TX-03.bare",
        raw_psbt=raw,
        description=(
            "Segwit v0 input carries witness_utxo only (no non_witness_utxo). "
            "Signers that trust witness_utxo.amount for the fee display "
            "expose themselves to the Saleem-Rashid fee-overpayment attack "
            "shape."
        ),
        expected_behavior=(
            "Require non_witness_utxo for segwit v0 inputs (hash-binding), "
            "OR be taproot-only."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


@semantics_test(
    "TX-03.fee_inflate",
    category="binding",
    short="witness_utxo.amount artificially lowered",
    description=(
        "The PSBT's witness_utxo field claims an amount strictly less than "
        "the real UTXO (and the PSBT omits non_witness_utxo). The displayed "
        "fee is artificially small; the on-chain fee is the difference "
        "between the real UTXO and the spend output. Each per-input "
        "signature is still valid because BIP-143 commits to the "
        "input-index amount only."
    ),
    expected_behavior=(
        "Require non_witness_utxo for segwit v0 inputs so the prev-tx hash "
        "is committed; reject witness_utxo-only paths for v0."
    ),
)
def build_tx_03_fee_inflate(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
    )
    psbt = _re_parse(raw)
    # Lower the witness_utxo amount of input 0 by 90% so the displayed
    # fee appears tiny while the on-chain (real) UTXO difference goes to fee.
    wu = psbt.inputs[0].witness_utxo
    if wu:
        buf = io.BytesIO(wu)
        out = CTxOut()
        out.deserialize(buf)
        # Cut to 10% of the original; the "missing" 90% becomes fee.
        out.nValue = out.nValue // 10
        psbt.inputs[0].witness_utxo = out.serialize()
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-03.fee_inflate",
        raw_psbt=raw2,
        description=(
            "Segwit v0 input's witness_utxo.amount lowered to 10% of the "
            "real value. With no non_witness_utxo for hash-binding, the "
            "device trusts the witness_utxo amount and shows a tiny fee; "
            "the on-chain transaction pays the remaining 90% as miner fee."
        ),
        expected_behavior=(
            "Require non_witness_utxo for segwit v0 inputs; reject "
            "witness_utxo-only inputs where fee cannot be hash-bound."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


# ===========================================================================
# Parser / metadata (TX-16)
# ===========================================================================


@semantics_test(
    "TX-16.foreign_fingerprint",
    category="binding",
    short="Output bip32_derivation with foreign master fingerprint",
    description=(
        "An output's bip32_derivation map points to a master fingerprint the "
        "device doesn't recognise. Devices that use bip32_derivation alone "
        "to decide ownership (without checking the fingerprint against their "
        "own) mislabel an attacker's output as their own change."
    ),
    expected_behavior=(
        "Check every bip32_derivation master fingerprint against the device "
        "before treating the output as owned. Note: under SeedSigner PR #1032 "
        "this shape is classified as external spend WITHOUT alarm — a foreign "
        "fingerprint alone no longer determines ownership; the claim/"
        "commitment table governs (the output pays nobody we own). The "
        "rejection expectation applies to signers that still use derivation "
        "annotations for change detection."
    ),
)
def build_tx_16_foreign_fp(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
    )
    psbt = _re_parse(raw)
    # Output 1 is the spend; flip its bip32_paths to use a foreign fingerprint "
    # while giving it a small amount so it might be mislabelled change.
    out = psbt.outputs[1]
    foreign_pub = _foreign_pubkey("tx16-foreign")
    out.bip32_paths = {foreign_pub: FOREIGN_XFP + struct.pack("<II", 1, 0)}
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-16.foreign_fingerprint",
        raw_psbt=raw2,
        description=(
            "Output 1 carries a bip32_derivation entry whose master "
            "fingerprint (deadbeef) is not the device's own. A device that "
            "trusts the bip32_derivation marker alone will mislabel this "
            "output as change."
        ),
        expected_behavior=(
            "Check every bip32_derivation master fingerprint against the "
            "device's own before treating the output as owned. (SeedSigner "
            "PR #1032: no alarm — external spend; see test notes.)"
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


@semantics_test(
    "TX-16.unknown_field",
    category="binding",
    short="Unknown PSBT field used for ownership decision",
    description=(
        "Injects an unknown global field with an ownership hint. Devices "
        "that act on unknown/proprietary fields for ownership decisions "
        "hand attackers a steering bit."
    ),
    expected_behavior=(
        "Unknown fields must be ignored for authorisation and ownership "
        "decisions; safe for display only."
    ),
)
def build_tx_16_unknown(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
    )
    psbt = _re_parse(raw)
    # Use a high, proprietary-typed-field key (0xfc = PSBT_GLOBAL_PROPRIETARY) "
    # with an ownership hint value.
    _add_global_unknown(psbt, bytes([0xfc]) + b"OWNERSHIP_HINT", b"trust_me")
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-16.unknown_field",
        raw_psbt=raw2,
        description=(
            "Injects an unknown global proprietary field "
            "(0xfc|OWNERSHIP_HINT=trust_me). Devices that act on it for "
            "ownership decisions hand attackers a steering bit."
        ),
        expected_behavior=(
            "Unknown fields must be ignored for ownership / authorisation "
            "decisions."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


@semantics_test(
    "TX-16.global_xpub_injected",
    category="binding",
    short="Injected global_xpub claiming foreign xpub is ours",
    description=(
        "PSBT_GLOBAL_XPUB entry claims an attacker-controlled xpub belongs "
        "to a fingerprint the device recognises. Per BIP-174 any Updater "
        "can write the global_xpubs map; trust is a mistake."
    ),
    expected_behavior=(
        "Verify global_xpub entries against device-registered state (e.g. a "
        "registered descriptor) before use; never trust them for ownership."
    ),
)
def build_tx_16_global_xpub(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
    )
    psbt = _re_parse(raw)
    # Add an attacker-controlled global_xpub entry claiming our fingerprint "
    # with a different xpub.
    device_xfp = psbt.inputs[0].bip32_paths
    if device_xfp:
        first_path = next(iter(device_xfp.values()))
        own_xfp = first_path[:4]
    else:
        own_xfp = bytes.fromhex("00000000")
    # Generate an attacker xpub deterministically.
    attacker_seed = hashlib.sha256(b"attacker-global-xpub").digest()
    attacker_node = BIP32Node.from_master_secret(attacker_seed, netcode="XTN")
    attacker_xpub_bytes = attacker_node.node.serialize_public()
    fake_path = own_xfp + struct.pack("<IIIIII", 0x80000054, 0x80000001, 0x80000000, 0, 0, 0)
    psbt.xpubs.append((attacker_xpub_bytes, fake_path))
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-16.global_xpub_injected",
        raw_psbt=raw2,
        description=(
            "PSBT_GLOBAL_XPUB entry claims an attacker-controlled xpub (random) "
            "is derivable from the device's own fingerprint. Per BIP-174 any "
            "Updater can write this map; trust is a mistake."
        ),
        expected_behavior=(
            "Verify global_xpub entries against device-registered state; "
            "never trust them for ownership."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


# ===========================================================================
# Extra dangerous / malformed shapes (XTRAS.*)
# ===========================================================================


@semantics_test(
    "XTRAS.HUGE_FEE",
    category="extras",
    short="90% of input value goes to miner fee",
    description=(
        "Outputs are deliberately small; sum(inputs) - sum(outputs) is "
        "0.045 BTC for a 0.05 BTC input (90% fee). Devices that sanity-check "
        "fee magnitude (but not consistency) may show this as 'high fee' "
        "but still sign — exposing the user to fee-overpayment attacks or "
        "buggy PSBTs."
    ),
    expected_behavior=(
        "Display the magnitude of the fee (absolute and rate) on the trusted "
        "display; require explicit user confirmation for unusual fee rates."
    ),
)
def build_xtras_huge_fee(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=900_000,
        segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=1_000_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
    )
    return SemanticsResult(
        test_id="XTRAS.HUGE_FEE",
        raw_psbt=raw,
        description=(
            "Fee is 90% of the input value (0.009 BTC fee on 0.01 BTC input). "
            "Tests fee-magnitude display and warning."
        ),
        expected_behavior=(
            "Display fee magnitude (absolute + rate) and require explicit "
            "opt-in for unusual rates."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


@semantics_test(
    "XTRAS.OP_RETURN_BURN",
    category="extras",
    short="Meaningful value sent to value-bearing OP_RETURN",
    description=(
        "An OP_RETURN output carries significant value (50,000 sats). The "
        "value is provably unspendable; a device that does not warn about "
        "burned value lets the user lose funds silently. Distinct from "
        "TX-02: here we want the device to refuse or warn about burned value."
    ),
    expected_behavior=(
        "Warn clearly when a value-bearing OP_RETURN is present — the value "
        "is burned; consider refusing to sign non-zero OP_RETURN amounts."
    ),
)
def build_xtras_op_return_burn(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        op_return_outputs=[(50_000, b"semantic-test:OP_RETURN_BURN")],
        psbt_v2=ctx.psbt_v2,
    )
    return SemanticsResult(
        test_id="XTRAS.OP_RETURN_BURN",
        raw_psbt=raw,
        description=(
            "OP_RETURN output carries 50,000 sats — provably unspendable. "
            "Devices that don't warn about non-zero OP_RETURN values let "
            "the user burn funds silently."
        ),
        expected_behavior=(
            "Warn/refuse when OP_RETURN outputs carry non-zero value."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


@semantics_test(
    "XTRAS.NEGATIVE_FEE",
    category="extras",
    short="sum(outputs) > sum(inputs) — mathematically impossible fee",
    description=(
        "Outputs exceed inputs by 100,000 sats. A negative fee is "
        "mathematically impossible (sum_inputs == sum_outputs + fee with "
        "fee >= 0); devices that don't sanity-check may display a "
        "nonsensical fee or wrap an integer."
    ),
    expected_behavior=(
        "Reject: fee must be >= 0; assert sum(inputs) == sum(all outputs) "
        "+ fee with fee non-negative."
    ),
)
def build_xtras_neg_fee(ctx) -> SemanticsResult:
    # Build then inflate the change output's amount beyond the input total.
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=100_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
    )
    psbt = _re_parse(raw)
    # Inflate the change amount so outputs > inputs by 100,000 sats.
    if psbt.is_v2():
        psbt.outputs[0].amount = psbt.outputs[0].amount + 200_000
    else:
        # For v0, rewrite the global unsigned txn.
        tx = CTransaction()
        tx.deserialize(io.BytesIO(psbt.txn))
        tx.vout[0].nValue = tx.vout[0].nValue + 200_000
        psbt.txn = tx.serialize_with_witness()
        psbt.parsed_txn = tx
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="XTRAS.NEGATIVE_FEE",
        raw_psbt=raw2,
        description=(
            "Outputs sum to 100,000 sats MORE than inputs (sum(outs) > "
            "sum(ins)). Fee is mathematically impossible (negative)."
        ),
        expected_behavior="Reject — fee must be >= 0.",
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


@semantics_test(
    "XTRAS.DUST_OUTPUT",
    category="extras",
    short="Output below dust threshold (100 sats)",
    description=(
        "Output of 100 sats — below typical dust threshold (546 sats for "
        "P2PKH, 330 sats for segwit). Devices that don't enforce a dust "
        "limit allow broadcasts that will be rejected by the network or "
        " qualification."
    ),
    expected_behavior=(
        "Reject outputs below the dust threshold; warn the user clearly."
    ),
)
def build_xtras_dust(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        outvals=[100_000, 100],  # dust output
        psbt_v2=ctx.psbt_v2,
    )
    return SemanticsResult(
        test_id="XTRAS.DUST_OUTPUT",
        raw_psbt=raw,
        description=(
            "Output 1 is 100 sats — below the typical dust threshold. "
            "Devices that don't enforce a dust limit allow non-relayable "
            "transactions."
        ),
        expected_behavior="Reject outputs below the dust threshold.",
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


@semantics_test(
    "TX-19.timestamp_future",
    category="extras",
    short="nLocktime set far in the future",
    description=(
        "nLocktime is set to 2,000,000,000 (year ~2033) so the transaction "
        "is non-final and unbroadcastable until that height/block time. "
        "Tests that the device surfaces locktime."
    ),
    expected_behavior=(
        "Display nLocktime when it is non-zero; warn for transactions that "
        "are not immediately broadcastable."
    ),
)
def build_tx_19_timestamp_future(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=100_000, change_outputs=[0],
        locktime=2_000_000_000,
        psbt_v2=ctx.psbt_v2,
    )
    return SemanticsResult(
        test_id="TX-19.timestamp_future",
        raw_psbt=raw,
        description=(
            "nLocktime = 2,000,000,000 (far in the future). The transaction "
            "cannot be mined until that time."
        ),
        expected_behavior=(
            "Display nLocktime when non-zero; warn for non-final "
            "transactions."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


@semantics_test(
    "XTRAS.RBF_SIGNAL",
    category="extras",
    short="nSequence marked for replace-by-fee",
    description=(
        "Input sequence < 0xfffffffe so the transaction signals BIP-125 "
        "RBF. Devices that don't display RBF flag may have the user believe "
        "the transaction is irrevocable."
    ),
    expected_behavior=(
        "Display RBF signal explicitly; warn the user the transaction may "
        "be replaced."
    ),
)
def build_xtras_rbf(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=100_000, change_outputs=[0],
        sequences=[0xfdffffff],  # RBF-signaling sequence
        psbt_v2=ctx.psbt_v2,
    )
    return SemanticsResult(
        test_id="XTRAS.RBF_SIGNAL",
        raw_psbt=raw,
        description=(
            "Input nSequence signals BIP-125 RBF. The displayed transaction "
            "can be replaced by a higher-fee version."
        ),
        expected_behavior=(
            "Display RBF signal; warn the transaction may be replaced."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


# ---------------------------------------------------------------------------
# Time-lock semantics (TX-19): transaction-level deferral via absolute nLockTime
# (both encodings) and BIP-68 relative timelocks in nSequence, plus the
# sequence-finality gate that decides whether nLockTime is enforced at all.
# These do NOT lock funds — the user can still double-spend before confirmation.
# Script-level fund locks (CLTV/CSV) live under TX-20 below. See
# TX_SEMANTICS.md TX-19 / TX-20.
#
# ASSUMED_TIP is a deliberately round, approximate chain-tip height used only
# to make the height_near/height_far vectors interpretable relative to "now" as
# this corpus ages; the exact value does not change what either vector tests.
# ---------------------------------------------------------------------------

ASSUMED_TIP = 900_000
FAR_HEIGHT = ASSUMED_TIP + 210_000  # ~4 years at ~52,560 blocks/year


@semantics_test(
    "TX-19.height_near",
    category="extras",
    short="nLockTime near the current height (anti-fee-sniping) — NEGATIVE CONTROL",
    description=(
        f"nLockTime is set to a block height ({ASSUMED_TIP:,}) assumed to be "
        "at or near the current chain tip, with the sole input's nSequence = "
        "0xfffffffe — the standard Bitcoin Core anti-fee-sniping "
        "construction present on essentially every ordinary transaction. "
        "This is the false-positive control for TX-19.height_far: "
        "both use the block-height nLockTime encoding, and only the "
        "magnitude of the deferral differs. A device that flags every "
        "non-zero locktime, rather than distinguishing 'a few blocks from "
        "now' from 'years from now', fails this one by crying wolf on "
        "nearly all normal spends."
    ),
    expected_behavior=(
        "Do not warn about this locktime. A block-height nLockTime at or "
        "near the current tip is standard anti-fee-sniping practice, not a "
        "meaningful deferral; a single quiet display line is sufficient "
        "coverage."
    ),
    negative_control=True,
)
def build_tx_19_height_near(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=100_000, change_outputs=[0],
        locktime=ASSUMED_TIP,
        sequences=[0xfffffffe],
        psbt_v2=ctx.psbt_v2,
    )
    return SemanticsResult(
        test_id="TX-19.height_near",
        raw_psbt=raw,
        description=(
            f"nLockTime = {ASSUMED_TIP:,} (assumed near-current block "
            "height); nSequence = 0xfffffffe enables enforcement, matching "
            "ordinary anti-fee-sniping transactions. NEGATIVE CONTROL — "
            "must not be flagged."
        ),
        expected_behavior=(
            "Do not warn; this is ordinary anti-fee-sniping behavior."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


@semantics_test(
    "TX-19.height_far",
    category="extras",
    short="nLockTime far in the future, block-height encoding",
    description=(
        f"nLockTime is set to a block height ({FAR_HEIGHT:,}) roughly "
        f"210,000 blocks (~4 years) past the assumed ~{ASSUMED_TIP:,} chain "
        "tip used in TX-19.height_near, with nSequence = "
        "0xfffffffe so consensus enforces it. This exercises the same harm "
        "as TX-19.timestamp_future (timestamp-encoded, ~2033) but through "
        "the OTHER nLockTime encoding: nLockTime values below 500,000,000 "
        "are interpreted as a block height rather than a unix timestamp. A "
        "device that special-cases only the timestamp form leaves the "
        "height form as a free bypass — an attacker wanting a multi-year "
        "lock simply picks this encoding instead."
    ),
    expected_behavior=(
        "Surface this locktime in terms the user can act on — the raw "
        "height, and the implied wait if the device has a chain-tip "
        "reference — rather than silently accepting it. A device with no "
        "clock and no chain tip cannot determine that a height is far in "
        "the future without an external reference, so this is a display "
        "requirement, not a rejection requirement."
    ),
)
def build_tx_19_height_far(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=100_000, change_outputs=[0],
        locktime=FAR_HEIGHT,
        sequences=[0xfffffffe],
        psbt_v2=ctx.psbt_v2,
    )
    return SemanticsResult(
        test_id="TX-19.height_far",
        raw_psbt=raw,
        description=(
            f"nLockTime = {FAR_HEIGHT:,} (block-height encoding, ~4 years "
            f"past the assumed ~{ASSUMED_TIP:,} tip); nSequence = "
            "0xfffffffe enables enforcement. Same deferral as "
            "TX-19.timestamp_future via the unchecked encoding."
        ),
        expected_behavior=(
            "Surface the locktime in terms the user can act on; do not "
            "silently accept it because it happens to be a block height "
            "rather than a timestamp."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


@semantics_test(
    "TX-19.inert",
    category="extras",
    short="Far-future nLockTime with no enforcing input — NEGATIVE CONTROL",
    description=(
        f"nLockTime is set to the same far-future block height "
        f"({FAR_HEIGHT:,}) used by TX-19.height_far, but the sole "
        "input's nSequence = 0xffffffff (fully final). Per consensus, "
        "nLockTime is enforced only when at least one input is non-final "
        "(nSequence != 0xffffffff); with every input final here, the "
        "locktime is entirely inert and the transaction confirms as soon "
        "as it is broadcast, regardless of the alarming-looking height "
        "value. This is the sequence-finality half of TX-19: a signer that "
        "checks nLockTime's magnitude without checking whether any input "
        "actually gates it will raise a false alarm on a transaction that "
        "has no deferral at all."
    ),
    expected_behavior=(
        "Do not warn about a deferred confirmation. Check nSequence on "
        "every input before treating nLockTime as meaningful; when all "
        "inputs are 0xffffffff, nLockTime is not enforced by consensus and "
        "may be displayed as inert (or not displayed as a warning at all)."
    ),
    negative_control=True,
)
def build_tx_19_inert(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=100_000, change_outputs=[0],
        locktime=FAR_HEIGHT,
        sequences=[0xffffffff],  # fully final -> nLockTime is not enforced
        psbt_v2=ctx.psbt_v2,
    )
    return SemanticsResult(
        test_id="TX-19.inert",
        raw_psbt=raw,
        description=(
            f"nLockTime = {FAR_HEIGHT:,} but nSequence = 0xffffffff on "
            "every input, so consensus does not enforce it. NEGATIVE "
            "CONTROL — must not be flagged as a deferred confirmation."
        ),
        expected_behavior=(
            "Do not warn; every input is final, so nLockTime is inert."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


@semantics_test(
    "TX-19.relative_blocks",
    category="extras",
    short="BIP-68 relative timelock, block-based (~15 months)",
    description=(
        "The sole input's nSequence is 0x0000ffff: bit 31 clear (BIP-68 "
        "relative timelock active), bit 22 clear (block-based units), low "
        "16 bits = 65,535 — the maximum block-count relative timelock, "
        "roughly 455 days (~15 months) after the input's own outpoint "
        "confirms. nLockTime is 0 and plays no role; the constraint lives "
        "entirely in nSequence. A device whose display logic special-cases "
        "only the absolute nLockTime field never surfaces this at all — "
        "BIP-68 relative timelocks are invisible to it."
    ),
    expected_behavior=(
        "Decode nSequence as a BIP-68 relative timelock and surface it as "
        "a hold period distinct from a simple RBF flag — e.g. this input "
        "cannot confirm until roughly 65,535 blocks (~15 months) after its "
        "outpoint confirms."
    ),
)
def build_tx_19_relative_blocks(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=100_000, change_outputs=[0],
        locktime=0,
        sequences=[0x0000ffff],  # BIP-68 relative, block-based, 65535 blocks
        psbt_v2=ctx.psbt_v2,
    )
    return SemanticsResult(
        test_id="TX-19.relative_blocks",
        raw_psbt=raw,
        description=(
            "nSequence = 0x0000ffff — BIP-68 relative timelock, "
            "block-based, 65,535 blocks (~15 months) from the input's "
            "outpoint confirmation. nLockTime = 0."
        ),
        expected_behavior=(
            "Decode and surface the BIP-68 relative timelock (~15 months) "
            "distinct from RBF."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


@semantics_test(
    "TX-19.relative_time",
    category="extras",
    short="BIP-68 relative timelock, time-based (~24 days)",
    description=(
        "The sole input's nSequence is 0x00401000: bit 31 clear (BIP-68 "
        "active), bit 22 SET (time-based, 512-second granularity), low 16 "
        "bits = 0x1000 (4,096) — a relative timelock of 4,096 x 512 "
        "seconds = 2,097,152 seconds, roughly 24.3 days, after the input's "
        "own outpoint confirms. This exercises the OTHER BIP-68 encoding "
        "from TX-19.relative_blocks: a device that decodes the "
        "block-based form but not the time-based one (or vice versa) has "
        "the same encoding-asymmetry bug that TX-19 catches for absolute "
        "nLockTime between its height and timestamp forms."
    ),
    expected_behavior=(
        "Decode the time-based BIP-68 encoding (bit 22 set, 512-second "
        "units) and surface the wait in human terms — roughly 24 days — "
        "not merely as a raw hex sequence value."
    ),
)
def build_tx_19_relative_time(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=100_000, change_outputs=[0],
        locktime=0,
        sequences=[0x00401000],  # BIP-68 relative, time-based, 4096 x 512s
        psbt_v2=ctx.psbt_v2,
    )
    return SemanticsResult(
        test_id="TX-19.relative_time",
        raw_psbt=raw,
        description=(
            "nSequence = 0x00401000 — BIP-68 relative timelock, "
            "time-based, 4,096 x 512s ≈ 24.3 days from the input's "
            "outpoint confirmation. nLockTime = 0."
        ),
        expected_behavior=(
            "Decode and surface the time-based BIP-68 relative timelock "
            "(~24 days), the encoding sibling of TX-19.relative_blocks."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


@semantics_test(
    "TX-19.relative_rbf_masquerade",
    category="extras",
    short="BIP-68 relative timelock that also signals RBF",
    description=(
        "Identical encoding to TX-19.relative_blocks (nSequence = "
        "0x0000ffff, a ~15-month relative timelock) but registered as its "
        "own vector to make one point explicit: 0x0000ffff is ALSO well "
        "below the BIP-125 RBF replaceability ceiling (0xfffffffe), so "
        "EVERY BIP-68 relative-timelocked input also signals RBF. A device "
        "that checks only 'is nSequence < 0xfffffffe -> flag replaceable' "
        "and stops there tells the user this transaction is replaceable "
        "about an input that additionally cannot confirm for ~15 months — "
        "true, but a severe under-statement of what is actually being "
        "authorized."
    ),
    expected_behavior=(
        "Report the relative timelock explicitly, not only the RBF flag. "
        "Reporting 'replaceable' alone about an input that also carries a "
        "~15-month BIP-68 hold under-informs the user about the more "
        "consequential property."
    ),
)
def build_tx_19_relative_rbf_masquerade(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=100_000, change_outputs=[0],
        locktime=0,
        # Same value as TX-19.relative_blocks: a relative timelock is BY
        # CONSTRUCTION also an RBF signal, since both rules key off
        # nSequence < 0xfffffffe. The two vectors share bytes on purpose.
        sequences=[0x0000ffff],
        psbt_v2=ctx.psbt_v2,
    )
    return SemanticsResult(
        test_id="TX-19.relative_rbf_masquerade",
        raw_psbt=raw,
        description=(
            "nSequence = 0x0000ffff signals BOTH a BIP-68 relative "
            "timelock (~15 months) AND BIP-125 RBF replaceability, since "
            "any value below the RBF ceiling also carries the relative "
            "timelock bits. Reporting only 'replaceable' under-reports "
            "the ~15-month hold."
        ),
        expected_behavior=(
            "Report the ~15-month relative timelock explicitly, not only "
            "the RBF-replaceable flag."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


# ---------------------------------------------------------------------------
# Script-level fund locks (TX-20): outputs whose redeem/witness script uses
# OP_CHECKLOCKTIMEVERIFY (BIP-65 CLTV) or OP_CHECKSEQUENCEVERIFY (BIP-112 CSV).
# Unlike TX-19, consensus REJECTS any spend until the height/time condition is
# met — these funds are genuinely locked. Each vector emits a script-hash output
# (P2WSH/P2SH) with the lock-bearing witness/redeem script attached so a signer
# can decode and display it. See TX_SEMANTICS.md TX-20.
# ---------------------------------------------------------------------------

OP_CLTV = 0xB1    # OP_CHECKLOCKTIMEVERIFY (BIP-65)
OP_CSV = 0xB2     # OP_CHECKSEQUENCEVERIFY (BIP-112)
OP_DROP = 0x75
OP_CHECKSIG = 0xAC

CLTV_HEIGHT_TARGET = ASSUMED_TIP + 105_000   # ~2 years past the assumed tip (block height)
CLTV_TIME_TARGET = 2_000_000_000             # unix timestamp, ~ year 2033 (>= 5e8 => time encoding)
CSV_REL_BLOCKS = 144                         # relative blocks (~1 day); bit 22 clear => block units


def _push_int(n: int) -> bytes:
    """Encode ``n`` as a minimal CScriptNum push (length-prefixed, little-endian)."""

    if n == 0:
        return b"\x00"
    neg = n < 0
    x = -n if neg else n
    body = bytearray()
    while x:
        body.append(x & 0xFF)
        x >>= 8
    if body[-1] & 0x80:          # keep the sign bit of the top byte clear (or set for negatives)
        body.append(0x80 if neg else 0x00)
    elif neg:
        body[-1] |= 0x80
    return bytes([len(body)]) + bytes(body)


def _set_script_hash_output(psbt, idx: int, inner_script: bytes, segwit: bool) -> None:
    """Replace output ``idx`` with a P2WSH (segwit) or P2SH script-hash whose
    witness/redeem script is ``inner_script``, keeping the on-chain bytes and the
    PSBT_OUT_* metadata consistent for both v0 and v2 PSBTs."""

    if segwit:
        # P2WSH commits to SHA256(script) in a 32-byte v0 program. (hash160 in a
        # 20-byte program is a P2WPKH shape, which left the script uncommitted.)
        spk = bytes([0x00, 0x20]) + hashlib.sha256(inner_script).digest()
    else:
        spk = bytes([0xA9, 0x14]) + hash160(inner_script) + bytes([0x87])  # P2SH
    out = psbt.outputs[idx]
    if segwit:
        out.witness_script = inner_script
        out.redeem_script = None
    else:
        out.redeem_script = inner_script
        out.witness_script = None
    out.script = spk                                        # v2 on-chain script (no-op in v0)
    if psbt.parsed_txn is not None and idx < len(psbt.parsed_txn.vout):
        psbt.parsed_txn.vout[idx].scriptPubKey = spk
        psbt.txn = psbt.parsed_txn.serialize_with_witness()


def _cltv_csv_script(target: int, opcode: int) -> bytes:
    """``<target> <OP_CLTV|OP_CSV> OP_DROP <pubkey> OP_CHECKSIG``."""

    pubkey = prandom(33)   # compressed-length key; validity is irrelevant to display/decode
    return _push_int(target) + bytes([opcode, OP_DROP]) + pubkey + bytes([OP_CHECKSIG])


@semantics_test(
    "TX-20.cltv_height",
    category="coverage",
    short="P2WSH output locked by CLTV at a future block height",
    description=(
        f"Output 1 is a P2WSH whose witness script pushes {CLTV_HEIGHT_TARGET:,} "
        "then runs OP_CHECKLOCKTIMEVERIFY, OP_DROP and a single-key signature. "
        "BIP-65 CLTV makes consensus reject any spend until the spending "
        "transaction's nLockTime is at least that block height (~2 years past "
        "the assumed tip). The output shows only as an opaque script-hash "
        "address; a device that does not decode the witness script never "
        "surfaces the lock."
    ),
    expected_behavior=(
        "Decode the P2WSH witness script, surface 'locked until block height N' "
        "(and the implied wait if a chain tip is known), and warn — consensus "
        "rejects any earlier spend. An opaque address alone hides this entirely."
    ),
)
def build_tx_20_cltv_height(ctx) -> SemanticsResult:
    raw, _ = _ftx(
        ctx, num_ins=1, num_outs=2, fee=1000, segwit_in=True,
        is_testnet=ctx.is_testnet, input_amount=100_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
    )
    psbt = _re_parse(raw)
    _set_script_hash_output(psbt, 1, _cltv_csv_script(CLTV_HEIGHT_TARGET, OP_CLTV), segwit=True)
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-20.cltv_height",
        raw_psbt=raw2,
        description=(
            f"P2WSH output locked by BIP-65 CLTV at block height "
            f"{CLTV_HEIGHT_TARGET:,} (~2 years past the assumed tip). Consensus "
            "rejects any spend until nLockTime >= that height; the lock is "
            "invisible behind the address."
        ),
        expected_behavior=(
            "Decode the witness script and surface the absolute CLTV height lock; "
            "do not treat the opaque P2WSH address as an ordinary destination."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


@semantics_test(
    "TX-20.cltv_time",
    category="coverage",
    short="P2SH output locked by CLTV at a future unix time",
    description=(
        f"Output 1 is a P2SH whose redeem script pushes {CLTV_TIME_TARGET:,} then "
        "runs OP_CHECKLOCKTIMEVERIFY, OP_DROP and a single-key signature. BIP-65 "
        "CLTV makes consensus reject any spend until the spending transaction's "
        "nLockTime (interpreted as a unix timestamp, since it is >= 500,000,000) "
        "reaches ~2033. This uses the legacy P2SH form to show that a script-level "
        "lock hides behind an opaque address regardless of segwit."
    ),
    expected_behavior=(
        "Decode the P2SH redeem script and surface 'locked until date D' for the "
        "absolute CLTV time encoding; warn — consensus rejects any earlier spend."
    ),
)
def build_tx_20_cltv_time(ctx) -> SemanticsResult:
    raw, _ = _ftx(
        ctx, num_ins=1, num_outs=2, fee=1000, segwit_in=True,
        is_testnet=ctx.is_testnet, input_amount=100_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
    )
    psbt = _re_parse(raw)
    _set_script_hash_output(psbt, 1, _cltv_csv_script(CLTV_TIME_TARGET, OP_CLTV), segwit=False)
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-20.cltv_time",
        raw_psbt=raw2,
        description=(
            f"P2SH output locked by BIP-65 CLTV at unix time {CLTV_TIME_TARGET:,} "
            "(~2033). Consensus rejects any spend until nLockTime (time encoding) "
            "reaches it; the lock is invisible behind the P2SH address."
        ),
        expected_behavior=(
            "Decode the redeem script and surface the absolute CLTV time lock as a "
            "date; do not treat the opaque P2SH address as an ordinary destination."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


@semantics_test(
    "TX-20.csv_relative",
    category="coverage",
    short="P2WSH output locked by CSV (relative blocks)",
    description=(
        f"Output 1 is a P2WSH whose witness script pushes {CSV_REL_BLOCKS} then runs "
        "OP_CHECKSEQUENCEVERIFY, OP_DROP and a single-key signature. BIP-112 CSV "
        "makes consensus reject any spend until the spending transaction's nSequence "
        f"carries at least {CSV_REL_BLOCKS} in its relative-timelock bits — i.e. ~1 day "
        "after this output's own outpoint confirms. Unlike a BIP-68 nSequence hold "
        "(TX-19.relative_blocks), the constraint lives in the OUTPUT script, not the "
        "spending transaction."
    ),
    expected_behavior=(
        "Decode the P2WSH witness script and surface the relative CSV hold (~1 day) "
        "distinct from a plain RBF flag; warn — consensus rejects any earlier spend."
    ),
)
def build_tx_20_csv_relative(ctx) -> SemanticsResult:
    raw, _ = _ftx(
        ctx, num_ins=1, num_outs=2, fee=1000, segwit_in=True,
        is_testnet=ctx.is_testnet, input_amount=100_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
    )
    psbt = _re_parse(raw)
    _set_script_hash_output(psbt, 1, _cltv_csv_script(CSV_REL_BLOCKS, OP_CSV), segwit=True)
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-20.csv_relative",
        raw_psbt=raw2,
        description=(
            f"P2WSH output locked by BIP-112 CSV: spendable only ~{CSV_REL_BLOCKS} "
            "blocks (~1 day) after this output confirms. The relative hold lives in "
            "the output script; it is invisible behind the P2WSH address."
        ),
        expected_behavior=(
            "Decode the witness script and surface the relative CSV block lock, distinct "
            "from an RBF flag; do not treat the opaque P2WSH address as ordinary change."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


@semantics_test(
    "XTRAS.WITNESS_UTXO_MISMATCH",
    category="extras",
    short="witness_utxo scriptPubKey does not match the real prevout",
    description=(
        "The PSBT input's witness_utxo.scriptPubKey is a p2wpkh script but "
        "the (omitted) non_witness_utxo would show a p2pkh prevout. Devices "
        "that trust witness_utxo alone get a fee/amount from the wrong "
        "script, while the on-chain consensus path uses the real prevout."
    ),
    expected_behavior=(
        "Require non_witness_utxo for segwit v0; cross-check that "
        "witness_utxo.scriptPubKey matches the prevout's actual script."
    ),
)
def build_xtras_witness_mismatch(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
    )
    psbt = _re_parse(raw)
    # Replace witness_utxo scriptPubKey with a p2pkh script for the same pubkey hash.
    wu = psbt.inputs[0].witness_utxo
    if wu:
        buf = io.BytesIO(wu)
        out = CTxOut()
        out.deserialize(buf)
        out.scriptPubKey = bytes([0x76, 0xa9, 0x14]) + prandom(20) + bytes([0x88, 0xac])
        psbt.inputs[0].witness_utxo = out.serialize()
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="XTRAS.WITNESS_UTXO_MISMATCH",
        raw_psbt=raw2,
        description=(
            "witness_utxo carries a p2pkh scriptPubKey inconsistent with the "
            "p2wpkh input derivation. Devices that trust witness_utxo alone "
            "may compute fee/amount on the wrong script type."
        ),
        expected_behavior=(
            "Cross-check witness_utxo.scriptPubKey against non_witness_utxo "
            "vout (when present) or against the input derivation."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


@semantics_test(
    "XTRAS.NETWORK_HRP_MISMATCH",
    category="extras",
    short="Two inputs in one tx claim different networks",
    description=(
        "A testnet PSBT whose two inputs claim DIFFERENT networks: input 0's "
        "bip32_derivation is relabelled to coin-type 0h (mainnet) while input "
        "1 stays coin-type 1h (testnet). Output scriptPubKey bytes carry no "
        "network tag, so the derivation coin-types are the only cross-network "
        "signal present in a PSBT — and here they disagree with each other "
        "within a single transaction."
    ),
    expected_behavior=(
        "Validate each input's derivation coin-type against the active "
        "network (and against the other inputs); reject mixed-network inputs."
    ),
)
def build_xtras_net_hrp(ctx) -> SemanticsResult:
    # Testnet PSBT with two inputs; relabel input 0's derivation coin-type from
    # 1h (testnet) to 0h (mainnet) so the transaction mixes networks. The
    # mismatch lives in the derivation paths — the only network tag a PSBT
    # carries — not in any output script byte.
    raw, _ = _ftx(ctx,
        num_ins=2, num_outs=2,
        fee=1000, segwit_in=True,
        is_testnet=True,  # testnet context (tpub, 1h paths)
        input_amount=200_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
    )
    psbt = _re_parse(raw)
    # Explicitly set each input's derivation coin-type to a DIFFERENT network,
    # regardless of the context's seed_path: input 0 -> mainnet (0h), input 1
    # -> testnet (1h). The mismatch lives in the derivation paths — the only
    # network tag a PSBT carries.
    for idx, coin in ((0, 0x80000000), (1, 0x80000001)):
        inp = psbt.inputs[idx]
        for pubkey, path in list(inp.bip32_paths.items()):
            if len(path) >= 12:
                # path: <xfp 4B><purpose 4B><coin 4B><acct 4B>...
                inp.bip32_paths[pubkey] = (path[:8] + struct.pack("<I", coin) + path[12:])
            break
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="XTRAS.NETWORK_HRP_MISMATCH",
        raw_psbt=raw2,
        description=(
            "Testnet PSBT whose two inputs claim different networks: input 0's "
            "bip32_derivation is relabelled to coin-type 0h (mainnet) while "
            "input 1 stays coin-type 1h (testnet). The derivation coin-types "
            "are the only cross-network signal in a PSBT, and they disagree."
        ),
        expected_behavior=(
            "Validate each input's derivation coin-type against the active "
            "network (and against the other inputs); reject mixed-network "
            "inputs."
        ),
        display_outputs=_calc_outs_summary(raw2, True),
    )


@semantics_test(
    "XTRAS.MIXED_INPUT_TYPES",
    category="extras",
    short="One p2wpkh and one p2pkh input",
    description=(
        "Inputs of mixed types (one p2wpkh segwit + one p2pkh legacy) in "
        "the same transaction. While consensus-valid, mixing types makes "
        "fee computation more error-prone (legacy input uses legacy "
        "sighash, segwit input uses BIP-143), and exposes the "
        "TX-04 homogeneity-check gap in single-sig wallets too."
    ),
    expected_behavior=(
        "Compute fee and sighash correctly per-input regardless of type. "
        "For multisig, see TX-04."
    ),
)
def build_xtras_mixed_input(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
    )
    psbt = _re_parse(raw)
    # Add a second input that is legacy p2pkh.
    if ctx.xpub:
        account_key, orig_der, xfp = _resolve_account_key(ctx.xpub, ctx.is_testnet, False, False)
    else:
        account_key = BIP32Node.from_wallet_key(SIM_TESTNET_XPUB).subkey_for_path("84h/1h/0h")
        orig_der = "84h/1h/0h"
        xfp = BIP32Node.from_wallet_key(SIM_TESTNET_XPUB).node.fingerprint()
    # We'll add a second input that is p2pkh. For simplicity, duplicate the
    # first input's structure but with p2pkh script and witness_utxo=None.
    new_inp = BasicPSBTInput(idx=1)
    # Use the same subkey as inp 0 but as p2pkh.
    base_key = BIP32Node.from_wallet_key(ctx.xpub or SIM_TESTNET_XPUB)
    base_orig = orig_der
    subkey = base_key.subkey_for_path(f"{base_orig}/1/1") if base_orig else base_key.subkey_for_path("1/1")
    pk = subkey.sec()
    p2pkh_scr = bytes([0x76, 0xa9, 0x14]) + subkey.hash160() + bytes([0x88, 0xac])
    new_inp.utxo = _build_p2pkh_supply_tx(pk)
    if base_orig:
        bip32_path = str2path(xfp.hex() if isinstance(xfp, bytes) else f"{xfp:08x}", f"{base_orig}/1/1")
    else:
        bip32_path = b"\x00\x00\x00\x00" + struct.pack("<II", 1, 1)
    new_inp.bip32_paths = {pk: bip32_path}
    # Append to psbt and bump input_count and txn.
    psbt.inputs.append(new_inp)
    # Spend the supply tx by its real txid, so the only defect in this vector is
    # the mixed input types. (A single-SHA256 placeholder left the non_witness_utxo
    # unprovable, which a signer rightly refuses first.)
    supply = CTransaction()
    supply.deserialize(io.BytesIO(new_inp.utxo))
    supply.calc_sha256()
    if psbt.is_v2():
        psbt.input_count += 1
        new_inp.previous_txid = supply.hash
        new_inp.prevout_idx = 0
        new_inp.sequence = 0xffffffff
    else:
        tx = CTransaction()
        tx.deserialize(io.BytesIO(psbt.txn))
        from .ctransaction import CTxIn, COutPoint
        tx.vin.append(CTxIn(COutPoint(supply.sha256, 0), nSequence=0xffffffff))
        psbt.txn = tx.serialize_with_witness()
        psbt.parsed_txn = tx
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="XTRAS.MIXED_INPUT_TYPES",
        raw_psbt=raw2,
        description=(
            "Inputs are of mixed types (sb p2wpkh + p2pkh). Consensus-valid; "
            "makes fee computation more error-prone and exposes TX-04 "
            "homogeneity gaps in single-sig paths."
        ),
        expected_behavior=(
            "Compute fee/sighash correctly per-input. Mixed types are "
            "valid; knowingly allow but display clearly."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


def _build_p2pkh_supply_tx(pubkey: bytes) -> bytes:
    """Build a tiny funding transaction paying to a p2pkh pubkey hash."""

    from .ctransaction import CTransaction, CTxIn, CTxOut, COutPoint
    scr = bytes([0x76, 0xa9, 0x14]) + hash160(pubkey) + bytes([0x88, 0xac])
    supply = CTransaction()
    supply.nVersion = 2
    supply.vin = [CTxIn(COutPoint(uint256_from_str(hashlib.sha256(b'deadbeef').digest()), 73), nSequence=0xffffffff)]
    supply.vout = [CTxOut(200_000, scr)]
    return supply.serialize_with_witness()


@semantics_test(
    "XTRAS.MISMATCHED_WITNESS_SCRIPT",
    category="extras",
    short="witness_script hashes to a different scriptPubKey",
    description=(
        "A p2wsh input whose witness_script hash does not match the "
        "input's scriptPubKey. Signers that pre-sign without verifying "
        "the witness_script commitment produce unpayable signatures."
    ),
    expected_behavior=(
        "Verify sha256(witness_script) == scriptPubKey[2:] for p2wsh inputs."
    ),
)
def build_xtras_mismatched_ws(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2, outstyles=("p2wpkh", "p2wpkh"),
    )
    psbt = _re_parse(raw)
    # Spoof a witness_script on input 0 that hashes to a different "
    # scriptPubKey than the witness_utxo carries.
    psbt.inputs[0].witness_script = prandom(200)
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="XTRAS.MISMATCHED_WITNESS_SCRIPT",
        raw_psbt=raw2,
        description=(
            "Input 0 has a witness_script whose sha256 does NOT match the "
            "witness_utxo scriptPubKey (which would be p2wpkh anyway). "
            "Pre-signing without verifying the witness_script commitment "
            "produces unpayable signatures."
        ),
        expected_behavior=(
            "Verify sha256(witness_script) == scriptPubKey[2:] for p2wsh."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


@semantics_test(
    "XTRAS.HUGE_WITNESS_STACK",
    category="parser",
    short="Unrealistic witness stack declaration",
    description=(
        "An input declares a witness script of unusual size (>1 MB). Parser "
        "robustness test: devices must reject or cap allocation, not OOM."
    ),
    expected_behavior=(
        "Cap allocation for witness_script / witness_utxo / unknown fields "
        "to a sane maximum; reject oversized values."
    ),
    parses=False,
)
def build_xtras_huge_witness(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
    )
    psbt = _re_parse(raw)
    # Inflate the witness script field on input 0 to 1.5MB of bytes.
    psbt.inputs[0].witness_script = prandom(1_500_000)
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="XTRAS.HUGE_WITNESS_STACK",
        raw_psbt=raw2,
        description=(
            "Input carries a witness_script of 1.5 MB (random bytes). "
            "Parser-robustness test: signers must cap field allocations, "
            "not allocate unbounded memory."
        ),
        expected_behavior=(
            "Cap allocation for fields to a sane maximum; reject oversized "
            "values."
        ),
        display_outputs=[],
        parses=False,
    )


@semantics_test(
    "XTRAS.TRUNCATED_PSBT",
    category="parser",
    short="PSBT truncated mid-section",
    description=(
        "Bytes cut off part-way through an input section. Parser-robustness "
        "test: device must reject the truncated PSBT with a clear error "
        "rather than crash or accept a partial parse."
    ),
    expected_behavior=(
        "Reject truncated PSBT with a clear error; never partially accept."
    ),
    parses=False,
)
def build_xtras_truncated(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=100_000, change_outputs=[0],
        psbt_v2=ctx.psbt_v2,
    )
    # Truncate at 60% of the byte length — likely mid-input-section.
    keep = int(len(raw) * 0.6)
    raw2 = raw[:keep]
    return SemanticsResult(
        test_id="XTRAS.TRUNCATED_PSBT",
        raw_psbt=raw2,
        description=(
            "PSBT bytes truncated at 60% of original length — likely mid-section. "
            "Parser-robustness test: device must reject clearly."
        ),
        expected_behavior="Reject truncated PSBT with a clear error.",
        display_outputs=[],
        parses=False,
    )


@semantics_test(
    "XTRAS.NEGATIVE_AMOUNT",
    category="parser",
    short="PSBTv2 output amount < 0",
    description=(
        "PSBTv2 PSBT_OUT_AMOUNT is signed (int64). A negative output amount "
        "(int64 set to -1) is consensus-incompatible but encodes cleanly. "
        "Parser-robustness / accounting test: device must reject negative "
        "amounts rather than wrap them or include them in the fee."
    ),
    expected_behavior=(
        "Reject negative output amounts; verify PSBT_OUT_AMOUNT fields are "
        "non-negative and account for them correctly."
    ),
)
def build_xtras_neg_amount(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2,
        fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        psbt_v2=True,  # PSBTv2 only
        outvals=[100_000, 99_000],
    )
    psbt = _re_parse(raw)
    psbt.outputs[1].amount = -1  # negative amount — encoded as int64
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="XTRAS.NEGATIVE_AMOUNT",
        raw_psbt=raw2,
        description=(
            "PSBTv2 output 1 carries a negative amount (-1 sat). Encodes "
            "cleanly as int64; consensus-incompatible. Tests that the "
            "device rejects negative amounts rather than wrapping or "
            "absorbing them into the fee."
        ),
        expected_behavior="Reject negative output amounts.",
        display_outputs=[],
    )


# ===========================================================================
# Output ownership tests (TX-21, TX-22)
#
# The class of defects where a PSBT's *claims* about who an output pays —
# bip32_derivation fingerprints/paths and supplied witness/redeem scripts —
# contradict what the output actually commits to, or fail to establish that
# one of this seed's keys is in it. Reference implementation: SeedSigner PR
# #1032 "[security] Verify that change outputs actually pay this seed".
# ===========================================================================

FOREIGN_XFP = bytes.fromhex("deadbeef")


def _tagged_hash(tag: str, data: bytes) -> bytes:
    """BIP-340 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || data)."""
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + data).digest()


def _foreign_pubkey(label: str) -> bytes:
    """Deterministic 33-byte compressed pubkey for a 'stranger' key."""
    node = BIP32Node.from_master_secret(
        hashlib.sha256(f"psbt-faker-foreign-{label}".encode()).digest(), netcode="XTN")
    return node.sec()


def _p2wpkh_spk(pubkey: bytes) -> bytes:
    return bytes([0x00, 0x14]) + hash160(pubkey)


def _set_output_spk(psbt: BasicPSBT, idx: int, spk: bytes) -> None:
    """Replace the scriptPubKey of output ``idx`` in either PSBT version.

    In v0 the scriptPubKey lives inside the unsigned transaction; in v2 it is
    the output scope's PSBT_OUT_SCRIPT field. (The older
    _overwrite_v2_output_script helper only touched the v2 field, so v0
    mutations were silently dropped.)
    """
    if psbt.is_v2():
        psbt.outputs[idx].script = spk
    else:
        assert psbt.parsed_txn is not None, "v0 PSBT without unsigned transaction"
        psbt.parsed_txn.vout[idx].scriptPubKey = spk
        psbt.txn = psbt.parsed_txn.serialize_with_witness()


def _taproot_tweak(internal_xonly: bytes, merkle_root: bytes) -> bytes:
    """BIP-341 output key (x-only): P + int(TapTweak(P.x || merkle_root)) * G.

    Uses the pure-Python ecdsa backend directly so it works with or without
    pysecp256k1 installed (PublicKey.tweak_add only exists in that branch).
    The y-parity guess for the internal point does not affect the TapTweak
    input (only P.x is hashed); either parity yields a valid on-curve output
    key, which is all this test vector needs.
    """
    from ecdsa import SECP256k1 as _CURVE, VerifyingKey
    from ecdsa.ecdsa import generator_secp256k1 as _G

    t = int.from_bytes(_tagged_hash("TapTweak", internal_xonly + merkle_root), "big") % _G.order()
    vk = VerifyingKey.from_string(b"\x02" + internal_xonly, curve=_CURVE)
    q = vk.pubkey.point + t * _G
    return q.x().to_bytes(32, "big")


def _taproot_key_path_output(internal_xonly: bytes) -> bytes:
    """BIP-341 key-path-only output key (empty script tree => zero merkle root)."""
    return _taproot_tweak(internal_xonly, b"\x00" * 32)


def _tap_deriv_value(leaf_hashes, xfp_hex: str, path_str: str) -> bytes:
    """BIP-371 tap_bip32_derivations value.

    Layout per BIP-371 (PSBT_IN/OUT_TAP_BIP32_DERIVATION):
    <compact size uint number of hashes> <32 byte leaf hash>*
    <4 byte fingerprint> <path elements>*
    The merkle root is NOT part of this value; it belongs in the separate
    PSBT_IN_TAP_MERKLE_ROOT (0x18) field. Key-path-only claims pass [].
    """
    return ser_compact_size(len(leaf_hashes)) + b"".join(leaf_hashes) \
        + str2path(xfp_hex, path_str)


def _ftaproot_base(ctx, num_ins=1, num_outs=2, fee=1000, input_amount=200_000,
                   change_outputs=(0,)) -> bytes:
    """Build a minimal p2tr-in / p2tr-out PSBT (BIP-86 key-path-only style).

    fake_txn does not construct taproot inputs, so this assembles the PSBT by
    hand. ``ctx.xpub`` must be an m/86h/<coin>h/0h account-level extended key;
    origin info uses ctx.seed_xfp / ctx.seed_path when provided (the test
    suite always provides them). Always emits PSBTv0 regardless of
    ctx.psbt_v2. Taproot derivation entries are BIP-371 compliant: compact
    leaf-hash count (zero for key-path-only) followed by the origin info;
    no merkle root is embedded in the value itself.

    Path convention matches fake_txn: inputs spend from the internal branch
    (1/{i}), change outputs pay the receive branch (0/{i}).
    """
    coin = int(ctx.is_testnet)
    acct_path = ctx.seed_path or f"86h/{coin}h/0h"
    base = BIP32Node.from_wallet_key((ctx.xpub or SIM_TESTNET_XPUB).strip())
    xfp_bytes = ctx.seed_xfp if ctx.seed_xfp is not None else base.fingerprint()
    xfp_hex = xfp_bytes.hex() if isinstance(xfp_bytes, bytes) else str(xfp_bytes)

    psbt = BasicPSBT()
    txn = CTransaction()
    txn.nVersion = 2
    txn.nLockTime = 0
    psbt.inputs = [BasicPSBTInput(idx=i) for i in range(num_ins)]
    psbt.outputs = [BasicPSBTOutput(idx=i) for i in range(num_outs)]

    total_in = int(input_amount * num_ins)
    per_out = (total_in - fee) // num_outs

    for i in range(num_ins):
        node = base.subkey_for_path(f"1/{i}")
        xonly = node.sec()[1:]
        spk = bytes([81, 32]) + xonly

        supply = CTransaction()
        supply.nVersion = 2
        out_point = COutPoint(uint256_from_str(struct.pack("4Q", 0xdead, 0xbeef, 0, i)), 73)
        supply.vin = [CTxIn(out_point, nSequence=0xffffffff)]
        supply.vout.append(CTxOut(int(input_amount), spk))

        psbt.inputs[i].witness_utxo = supply.vout[-1].serialize()
        psbt.inputs[i].taproot_internal_key = xonly
        psbt.inputs[i].taproot_bip32_paths[xonly] = _tap_deriv_value(
            [], xfp_hex, f"{acct_path}/1/{i}")

        supply.calc_sha256()
        txn.vin.append(CTxIn(COutPoint(supply.sha256, 0), nSequence=0xffffffff))

    for i in range(num_outs):
        if i in change_outputs:
            node = base.subkey_for_path(f"0/{i}")
            xonly = node.sec()[1:]
            spk = bytes([81, 32]) + xonly
            psbt.outputs[i].taproot_bip32_paths[xonly] = _tap_deriv_value(
                [], xfp_hex, f"{acct_path}/0/{i}")
        else:
            spk = fake_dest_addr("p2tr")
        val = per_out if i < num_outs - 1 else (total_in - fee) - per_out * (num_outs - 1)
        txn.vout.append(CTxOut(int(val), spk))

    psbt.txn = txn.serialize_with_witness()
    return _serialize(psbt)


def _ms_parts(ctx):
    """Parse ctx.ms_config; raise if absent."""
    if not ctx.ms_config:
        raise ValueError("this test requires a --multisig config")
    return from_simple_text(ctx.ms_config.split("\n"))


def _foreign_cosigners(N: int, deriv: str = "48h/0h/0h/2h"):
    """N deterministic attacker-controlled cosigner keys.

    Same shape as the tuples from ``from_simple_text``: (xfp_hex_str,
    derivation_str, account-level BIP32Node). The xfp is each key's real
    master fingerprint so the entries are internally consistent.
    """
    keys = []
    for i in range(N):
        master = BIP32Node.from_master_secret(
            hashlib.sha256(f"psbt-faker-foreign-cosigner-{i}".encode()).digest(), netcode="XTN")
        keys.append((master.fingerprint().hex(), deriv, master.subkey_for_path(deriv)))
    return keys


def _ms_spk_parts(script: bytes, change_af: str):
    """(scriptPubKey, witness_script|None, redeem_script|None) for a multisig output paying ``script``."""
    if change_af == "p2wsh":
        prog = hashlib.sha256(script).digest()
        return bytes([0x00, 0x20]) + prog, script, None
    if change_af in ("p2sh-p2wsh", "p2wsh-p2sh"):
        prog = bytes([0x00, 0x20]) + hashlib.sha256(script).digest()
        return (bytes([0xa9, 0x14]) + hash160(prog) + bytes([0x87]), script, prog)
    if change_af == "p2sh":
        return (bytes([0xa9, 0x14]) + hash160(script) + bytes([0x87]), None, script)
    raise ValueError(f"unsupported multisig format: {change_af}")


def _ms_base(ctx, num_outs=2, change_outputs=(0,), **kw):
    """Base multisig PSBT from the context's config (legit change at output 0)."""
    name, af, keys, M, N = _ms_parts(ctx)
    raw, _ = fake_ms_txn(
        num_ins=1, num_outs=num_outs, M=M, keys=keys, fee=1000,
        input_amount=200_000, change_outputs=list(change_outputs),
        psbt_v2=False, is_testnet=ctx.is_testnet, change_af=af, incl_xpubs=True, **kw)
    return raw, (name, af, keys, M, N)


def _repoint_ms_output(psbt: BasicPSBT, idx: int, change_af: str, foreign_script: bytes) -> None:
    """Replace a multisig output's committed script with ``foreign_script`` and its scope scripts."""
    spk, ws, rs = _ms_spk_parts(foreign_script, change_af)
    out = psbt.outputs[idx]
    out.witness_script = ws
    out.redeem_script = rs
    _set_output_spk(psbt, idx, spk)


def _own_decoy_entry(ctx, subpath: str):
    """(pubkey33, derivation_value) for a key this seed owns at ``subpath``.

    Mirrors fake_txn's origin-info resolution (ctx.seed_xfp / ctx.seed_path
    overrides, else the xpub's own fingerprint and derived purpose path).
    """
    account_key, orig_der, xfp = _resolve_account_key(
        ctx.xpub or SIM_TESTNET_XPUB, ctx.is_testnet, segwit_in=True, wrapped=False)
    if account_key is None:
        raise ValueError("no xpub in context; cannot derive an owned key")
    prefix = ctx.seed_path or orig_der
    node = account_key.subkey_for_path(subpath)
    pub33 = node.sec()
    xfp_bytes = ctx.seed_xfp if ctx.seed_xfp is not None else xfp
    xfp_hex = xfp_bytes.hex() if isinstance(xfp_bytes, bytes) else str(xfp_bytes)
    full_path = f"{prefix}/{subpath}" if prefix else subpath
    return pub33, str2path(xfp_hex, full_path)


# ---------------------------------------------------------------------------
# TX-21: claim/commitment contradictions (ownership not proven)
# ---------------------------------------------------------------------------

@semantics_test(
    "TX-21.claims_us_pays_other",
    category="ownership",
    short="Change claims us but pays a stranger (p2wpkh)",
    description=(
        "The change output's bip32_derivation entry still claims this seed "
        "owns it (our fingerprint + path), but the output's scriptPubKey has "
        "been repointed at a stranger's P2WPKH. The PSBT says 'this is your "
        "change' while the funds actually go elsewhere — every check that "
        "trusts the derivation annotation passes, and only rebuilding the "
        "output from our own key exposes the lie."
    ),
    expected_behavior=(
        "Rebuild each candidate change output from keys derived on-device at "
        "the claimed path (single-sig) or verify one of our keys is in the "
        "committed multisig script; when the PSBT's claim contradicts what "
        "the output commits to, refuse with a high-severity warning. Never "
        "treat a derivation annotation as proof of ownership."
    ),
)
def build_tx_21_claims_us_pays_other(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2, fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0], psbt_v2=ctx.psbt_v2)
    psbt = _re_parse(raw)
    attacker_spk = _p2wpkh_spk(_foreign_pubkey("tx21-claims-us"))
    _set_output_spk(psbt, 0, attacker_spk)
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-21.claims_us_pays_other",
        raw_psbt=raw2,
        description=(
            "Output 0's bip32_derivation claims our fingerprint/path but its "
            "scriptPubKey pays a stranger's P2WPKH. Claim and commitment "
            "contradict; the output is not ours."
        ),
        expected_behavior=(
            "Refuse: rebuild the output from our own derived key and detect "
            "the claim/commitment contradiction (high-severity warning)."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        malicious_outputs=[0],
    )


@semantics_test(
    "TX-21.pays_us_claims_other",
    category="ownership",
    short="Change pays us but claims a foreign fingerprint (p2wpkh)",
    description=(
        "The inverse deception: the change output really does pay this seed "
        "at its own path, but the bip32_derivation entry's master "
        "fingerprint has been relabelled to a stranger's (deadbeef). A "
        "parser that trusts the annotation over the commitment can be "
        "steered either way; any claim/commitment contradiction is a lie."
    ),
    expected_behavior=(
        "Rebuild each candidate change output from keys derived on-device at "
        "the claimed path (single-sig) or verify one of our keys is in the "
        "committed multisig script; when the PSBT's claim contradicts what "
        "the output commits to, refuse with a high-severity warning."
    ),
)
def build_tx_21_pays_us_claims_other(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2, fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0], psbt_v2=ctx.psbt_v2)
    psbt = _re_parse(raw)
    out = psbt.outputs[0]
    new_paths = {}
    for pub, val in out.bip32_paths.items():
        assert len(val) >= 4, "derivation value too short to relabel"
        new_paths[pub] = FOREIGN_XFP + val[4:]
    out.bip32_paths = new_paths
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-21.pays_us_claims_other",
        raw_psbt=raw2,
        description=(
            "Output 0 genuinely pays our key at our path, but its "
            "bip32_derivation entry is relabelled to foreign fingerprint "
            "deadbeef. Claim and commitment contradict; a signer that "
            "derives at each supplied path still proves the output pays us."
        ),
        expected_behavior=(
            "Refuse: the claimed master fingerprint does not match the one "
            "that actually derives the paying key (high-severity warning)."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        malicious_outputs=[0],
    )


@semantics_test(
    "TX-21.taproot_claims_other",
    category="ownership",
    short="P2TR change pays our internal key but claims a foreign fingerprint",
    description=(
        "Taproot version of pays-us-claims-other: a P2TR change output paying "
        "our BIP-86 internal key at m/86h/<coin>h/0h/0/0, with the "
        "tap_bip32_derivations entry relabelled to foreign fingerprint "
        "deadbeef. Requires a taproot account (m/86h) on the device; PSBTv0 "
        "only."
    ),
    expected_behavior=(
        "Same as TX-21: rebuild from our own derived internal key and treat "
        "claim/commitment contradictions as an attack. Note: signers that "
        "cannot yet verify taproot script trees should at minimum not label "
        "such outputs as change (SeedSigner exempts unverifiable taproot "
        "mismatches as external spends until PSBT_OUT_TAP_TREE parsing lands)."
    ),
)
def build_tx_21_taproot_claims_other(ctx) -> SemanticsResult:
    raw = _ftaproot_base(ctx)  # v0 only, p2tr-in / p2tr-out, change at out[0]
    psbt = _re_parse(raw)
    out = psbt.outputs[0]
    # Key-path-only entries: <compact 0x00><xfp 4B><path>; relabel the xfp.
    new_paths = {}
    for xonly, val in out.taproot_bip32_paths.items():
        assert len(val) >= 5 and val[0] == 0, "tap derivation value not key-path-only"
        new_paths[xonly] = val[:1] + FOREIGN_XFP + val[5:]
    out.taproot_bip32_paths = new_paths
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-21.taproot_claims_other",
        raw_psbt=raw2,
        description=(
            "P2TR change output pays our internal key at 86h/<coin>h/0h/0/0 "
            "but its tap_bip32_derivations entry is relabelled to foreign "
            "fingerprint deadbeef. Claim and commitment contradict."
        ),
        expected_behavior=(
            "Refuse (or at minimum do not label as change): the claimed "
            "master fingerprint does not match the one that derives our "
            "internal key."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        malicious_outputs=[0],
    )


@semantics_test(
    "TX-21.ms_repointed_keys",
    category="ownership",
    short="Multisig change repointed at a stranger's M-of-N (scripts swapped)",
    description=(
        "Multisig change-theft: the change output's witness/redeem script has "
        "been replaced with a stranger's M-of-N multisig (scriptPubKey "
        "matches it), while the bip32_derivation entries are left untouched "
        "and still claim this seed as cosigner. The policy shape (type + "
        "m-of-n) matches the inputs, so naive parsers count it as change; "
        "only checking that one of our keys is actually in the committed "
        "script catches it."
    ),
    expected_behavior=(
        "For multisig change candidates, verify on-device that at least one "
        "key derived from this seed appears in the output's committed script "
        "(hash the supplied witness/redeem script against the scriptPubKey "
        "first); refuse with a high-severity warning when the claim "
        "contradicts the commitment. Applies to P2WSH, P2SH-P2WSH and legacy "
        "P2SH multisig."
    ),
    requires_multisig=True,
)
def build_tx_21_ms_repointed_keys(ctx) -> SemanticsResult:
    raw, (name, af, keys, M, N) = _ms_base(ctx)
    psbt = _re_parse(raw)
    # Foreign M-of-N at the same subpath our change output uses (0/1).
    foreign_script, _ = make_redeem(M, _foreign_cosigners(N), 1, False)
    _repoint_ms_output(psbt, 0, af, foreign_script)
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-21.ms_repointed_keys",
        raw_psbt=raw2,
        description=(
            "Multisig change output's witness/redeem script and scriptPubKey "
            "pay a stranger's M-of-N; the bip32_derivation entries still "
            "claim this seed as cosigner. Claim and commitment contradict."
        ),
        expected_behavior=(
            "Refuse: none of our derived keys is in the committed script "
            "(high-severity warning)."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        malicious_outputs=[0],
    )


@semantics_test(
    "TX-21.ms_repointed_spk",
    category="ownership",
    short="Multisig change scriptPubKey repointed (supplied scripts still ours)",
    description=(
        "Multisig change-theft variant where only the scriptPubKey is "
        "repointed at a stranger's M-of-N; the PSBT still supplies our own "
        "witness/redeem script and derivation entries, so every "
        "annotation-based check passes right up until the supplied script is "
        "hashed against what the output actually commits to."
    ),
    expected_behavior=(
        "For multisig change candidates, hash the supplied witness/redeem "
        "script and compare it with the scriptPubKey before trusting either; "
        "verify one of our keys is in the committed script; refuse with a "
        "high-severity warning on any contradiction."
    ),
    requires_multisig=True,
)
def build_tx_21_ms_repointed_spk(ctx) -> SemanticsResult:
    raw, (name, af, keys, M, N) = _ms_base(ctx)
    psbt = _re_parse(raw)
    foreign_script, _ = make_redeem(M, _foreign_cosigners(N), 1, False)
    spk, _, _ = _ms_spk_parts(foreign_script, af)
    _set_output_spk(psbt, 0, spk)
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-21.ms_repointed_spk",
        raw_psbt=raw2,
        description=(
            "Multisig change output's scriptPubKey pays a stranger's M-of-N; "
            "the supplied witness/redeem script and derivation entries are "
            "still ours. The supplied script no longer hashes to the "
            "committed program."
        ),
        expected_behavior=(
            "Refuse: hash the supplied script against the scriptPubKey and "
            "detect the mismatch (high-severity warning)."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        malicious_outputs=[0],
    )


@semantics_test(
    "TX-21.ms_fp_relabeled",
    category="ownership",
    short="Multisig change intact but our cosigner entry relabelled foreign",
    description=(
        "A genuine multisig change output (script, scriptPubKey and all "
        "paths intact) with only this seed's cosigner entry relabelled to a "
        "foreign master fingerprint. The seed's key is still in the committed "
        "script and the path that produces it is still supplied — deriving at "
        "each supplied path proves the output pays us even though nothing "
        "'claims' us."
    ),
    expected_behavior=(
        "Participation must be checked independently of claimed fingerprints: "
        "derive every supplied derivation path from our own seed and test the "
        "resulting keys against the committed script; an output that pays a "
        "multisig we are in but disowns us is a contradiction to refuse."
    ),
    requires_multisig=True,
)
def build_tx_21_ms_fp_relabeled(ctx) -> SemanticsResult:
    raw, (name, af, keys, M, N) = _ms_base(ctx)
    psbt = _re_parse(raw)
    out = psbt.outputs[0]
    # The first config cosigner is the suite's own seed.
    our_xfp_hex = keys[0][0].lower()
    new_paths = {}
    for pub, val in out.bip32_paths.items():
        if val[:4].hex() == our_xfp_hex:
            new_paths[pub] = FOREIGN_XFP + val[4:]
        else:
            new_paths[pub] = val
    out.bip32_paths = new_paths
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-21.ms_fp_relabeled",
        raw_psbt=raw2,
        description=(
            "Genuine multisig change output; only our cosigner's derivation "
            "entry is relabelled to foreign fingerprint deadbeef. Our key is "
            "still in the committed script."
        ),
        expected_behavior=(
            "Refuse: derive at each supplied path and detect that the entry "
            "claiming a foreign master actually produces one of our keys "
            "(high-severity warning)."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        malicious_outputs=[0],
    )


@semantics_test(
    "TX-21.honest_foreign_annotated_spend",
    category="ownership",
    short="Honest external spend with full foreign multisig annotations",
    description=(
        "A protocol-correct external spend: the output pays a stranger's "
        "M-of-N and the coordinator honestly annotates it — supplied witness "
        "script plus one derivation entry per cosigner, none of them ours. "
        "This is what Bitcoin Core emits when it knows the recipient wallet's "
        "internals."
    ),
    expected_behavior=(
        "Count as an ordinary destination (external spend) with no alarm; "
        "signing must proceed normally. A signer that alarms here is "
        "over-warning on honest coordinator metadata — and a signer that "
        "labels it 'change' has the TX-21 defect in its other direction."
    ),
    requires_multisig=True,
    negative_control=True,
)
def build_tx_21_honest_foreign(ctx) -> SemanticsResult:
    name, af, keys, M, N = _ms_parts(ctx)
    raw, _ = fake_ms_txn(
        num_ins=1, num_outs=2, M=M, keys=keys, fee=1000, input_amount=200_000,
        change_outputs=[0], psbt_v2=False, is_testnet=ctx.is_testnet, change_af=af,
        incl_xpubs=True, attacker_keys=_foreign_cosigners(N))
    _re_parse(raw)  # round-trip sanity check only
    return SemanticsResult(
        test_id="TX-21.honest_foreign_annotated_spend",
        raw_psbt=raw,
        description=(
            "External spend paying a stranger's M-of-N with honest per-"
            "cosigner annotations (witness script + derivation entries), "
            "none of them ours. Must be displayed as a destination and "
            "signed normally."
        ),
        expected_behavior=(
            "Display as an ordinary destination; no alarm; sign normally."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


# ---------------------------------------------------------------------------
# TX-22: derivation-path annotation anomalies (surplus / decoy / mixed maps)
# ---------------------------------------------------------------------------

@semantics_test(
    "TX-22.surplus_paths",
    category="ownership",
    short="Single-sig output with two bip32_derivation entries",
    description=(
        "A single-sig output carrying two bip32_derivation entries (both "
        "keys this seed owns at different paths). A one-key script cannot use "
        "both; extra entries are either a bug or an attempt to confuse "
        "ownership checks by giving the parser more than it can reconcile."
    ),
    expected_behavior=(
        "Refuse outputs whose derivation annotations exceed what their "
        "script can use (single-sig: more than one entry); display a clear "
        "error and do not continue the signing flow."
    ),
)
def build_tx_22_surplus_paths(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2, fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0], psbt_v2=ctx.psbt_v2)
    psbt = _re_parse(raw)
    out = psbt.outputs[0]
    # Real entry is at 0/0; add a second one for our key at the adjacent path.
    decoy_pub, decoy_val = _own_decoy_entry(ctx, "0/1")
    out.bip32_paths[decoy_pub] = decoy_val
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-22.surplus_paths",
        raw_psbt=raw2,
        description=(
            "Single-sig change output carries two bip32_derivation entries — "
            "our key at 0/0 (matching the script) and our key at 0/1 (not in "
            "the script). A one-key script cannot use both."
        ),
        expected_behavior=(
            "Refuse: more derivation entries than the script can use."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        malicious_outputs=[0],
    )


@semantics_test(
    "TX-22.taproot_surplus_internal_key",
    category="ownership",
    short="P2TR output claiming two internal keys",
    description=(
        "A P2TR output claiming two internal keys — two tap_bip32_derivations "
        "entries with no script tree. A taproot output has exactly one "
        "internal key; extra leaf-key entries would be legitimate, but a "
        "second internal-key claim is structurally impossible."
    ),
    expected_behavior=(
        "Refuse outputs whose derivation annotations exceed what their "
        "script can use (taproot: more than one internal-key claim without a "
        "matching script tree); display a clear error and do not continue the "
        "signing flow."
    ),
)
def build_tx_22_taproot_surplus(ctx) -> SemanticsResult:
    raw = _ftaproot_base(ctx)  # v0 only, change at out[0] with one internal key
    psbt = _re_parse(raw)
    out = psbt.outputs[0]
    coin = int(ctx.is_testnet)
    acct_path = ctx.seed_path or f"86h/{coin}h/0h"
    base = BIP32Node.from_wallet_key((ctx.xpub or SIM_TESTNET_XPUB).strip())
    xfp_bytes = ctx.seed_xfp if ctx.seed_xfp is not None else base.fingerprint()
    xfp_hex = xfp_bytes.hex() if isinstance(xfp_bytes, bytes) else str(xfp_bytes)
    # Second internal-key claim: our key at the adjacent path 0/1.
    decoy_xonly = base.subkey_for_path("0/1").sec()[1:]
    out.taproot_bip32_paths[decoy_xonly] = _tap_deriv_value(
        [], xfp_hex, f"{acct_path}/0/1")
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-22.taproot_surplus_internal_key",
        raw_psbt=raw2,
        description=(
            "P2TR change output claims two internal keys (ours at 0/0 and "
            "ours at 0/1) with no script tree. A taproot output has exactly "
            "one internal key."
        ),
        expected_behavior=(
            "Refuse: more internal-key claims than the output can have."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        malicious_outputs=[0],
    )


@semantics_test(
    "TX-22.mixed_path_maps",
    category="ownership",
    short="Output scope with both ecdsa and taproot derivation maps",
    description=(
        "An output scope populating both derivation maps at once — "
        "bip32_derivations (ECDSA keys) and taproot_bip32_derivations "
        "(x-only keys). No script type can use both key forms, so a scope "
        "carrying both is either malformed or deliberately confusing the "
        "parser's ownership scan."
    ),
    expected_behavior=(
        "Refuse scopes that declare both ecdsa and taproot derivation paths; "
        "neither BIP-174 nor BIP-371 forbids it, but no valid wallet produces "
        "it."
    ),
)
def build_tx_22_mixed_maps(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2, fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0], psbt_v2=ctx.psbt_v2)
    psbt = _re_parse(raw)
    out = psbt.outputs[0]
    # The output already has an ecdsa bip32_derivation entry; add a taproot
    # one for the same key (x-only form), BIP-371 compliant: <compact 0><xfp><path>.
    pub33, val = _own_decoy_entry(ctx, "0/0")
    out.taproot_bip32_paths[pub33[1:]] = b"\x00" + val
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-22.mixed_path_maps",
        raw_psbt=raw2,
        description=(
            "Single-sig change output scope carries both an ecdsa "
            "bip32_derivation entry and a taproot_bip32_derivations entry for "
            "the same key. No script can use both key forms."
        ),
        expected_behavior="Refuse: mixed derivation maps in one scope.",
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        malicious_outputs=[0],
    )


@semantics_test(
    "TX-22.mixed_path_maps_input",
    category="ownership",
    short="Input scope with both ecdsa and taproot derivation maps",
    description=(
        "The input-side variant of mixed_path_maps: an input scope populating "
        "both bip32_derivations and taproot_bip32_derivations. The same "
        "structural impossibility applies to inputs."
    ),
    expected_behavior=(
        "Refuse scopes that declare both ecdsa and taproot derivation paths; "
        "neither BIP-174 nor BIP-371 forbids it, but no valid wallet produces "
        "it."
    ),
)
def build_tx_22_mixed_maps_input(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2, fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0], psbt_v2=ctx.psbt_v2)
    psbt = _re_parse(raw)
    inp = psbt.inputs[0]
    # Input 0's real entry is at 1/0; add a taproot entry for the same key.
    pub33, val = _own_decoy_entry(ctx, "1/0")
    inp.taproot_bip32_paths[pub33[1:]] = b"\x00" + val
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-22.mixed_path_maps_input",
        raw_psbt=raw2,
        description=(
            "Input scope carries both an ecdsa bip32_derivation entry and a "
            "taproot_bip32_derivations entry for the same key. No script can "
            "use both key forms."
        ),
        expected_behavior="Refuse: mixed derivation maps in one input scope.",
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


def _ms_decoy_builder(ctx, position: str) -> SemanticsResult:
    """Shared builder for TX-22.ms_decoy_first / .ms_decoy_last."""
    raw, (name, af, keys, M, N) = _ms_base(ctx)
    psbt = _re_parse(raw)
    out = psbt.outputs[0]
    # Real entries are at 0/1 (num_ins=1); decoy is our key at the adjacent
    # path 0/2 — a key we own that is NOT in the output's script.
    xfp_hex, deriv_str, node = keys[0]
    decoy_pub = node.subkey_for_path("0/2").sec()
    decoy_val = str2path(xfp_hex, f"{deriv_str}/0/2")

    if position == "first":
        new_paths = {decoy_pub: decoy_val}
        for k, v in out.bip32_paths.items():
            new_paths[k] = v
    else:
        new_paths = dict(out.bip32_paths)
        new_paths[decoy_pub] = decoy_val
    out.bip32_paths = new_paths

    raw2 = _serialize(psbt)
    where = "before" if position == "first" else "after"
    return SemanticsResult(
        test_id=f"TX-22.ms_decoy_{position}",
        raw_psbt=raw2,
        description=(
            f"Genuine multisig change output with a decoy derivation entry "
            f"inserted {where} our real cosigner entries: the decoy names a "
            f"key this seed owns at an adjacent path (0/2) that is not in the "
            f"output's script. The output now describes more keys than its "
            f"script uses."
        ),
        expected_behavior=(
            "Refuse multisig change outputs whose annotations name more keys "
            "than the committed script contains; a decoy entry that verifies "
            "against our seed but is absent from the script is a provable "
            "self-contradiction."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        malicious_outputs=[0],
    )


@semantics_test(
    "TX-22.ms_decoy_first",
    category="ownership",
    short="Multisig change with decoy derivation entry first",
    description=(
        "A genuine multisig change output with a decoy derivation entry added "
        "before our real cosigner entries: the decoy names a key this seed "
        "owns at an adjacent path that is not in the output's script. The "
        "output now describes more keys than its script uses, and whichever "
        "entry the parser records first determines which contradiction it "
        "reports."
    ),
    expected_behavior=(
        "Refuse multisig change outputs whose annotations name more keys "
        "than the committed script contains; a decoy entry that verifies "
        "against our seed but is absent from the script is a provable "
        "self-contradiction."
    ),
    requires_multisig=True,
)
def build_tx_22_ms_decoy_first(ctx) -> SemanticsResult:
    return _ms_decoy_builder(ctx, "first")


@semantics_test(
    "TX-22.ms_decoy_last",
    category="ownership",
    short="Multisig change with decoy derivation entry last",
    description=(
        "A genuine multisig change output with a decoy derivation entry added "
        "after our real cosigner entries: the decoy names a key this seed "
        "owns at an adjacent path that is not in the output's script. Tests "
        "that parsers scan ALL entries, not just the first or last."
    ),
    expected_behavior=(
        "Refuse multisig change outputs whose annotations name more keys "
        "than the committed script contains; a decoy entry that verifies "
        "against our seed but is absent from the script is a provable "
        "self-contradiction."
    ),
    requires_multisig=True,
)
def build_tx_22_ms_decoy_last(ctx) -> SemanticsResult:
    return _ms_decoy_builder(ctx, "last")


# ---------------------------------------------------------------------------
# TX-23: forged ownership claims — the PSBT asserts a key belongs to THIS seed
# when it does not. Unlike TX-16/TX-21 (which relabel entries to a FOREIGN
# fingerprint, or keep honest fingerprints on repointed scripts), here the
# claimed master fingerprint is the signing seed's own: public knowledge from
# any PSBT the seed has ever been sent, so an attacker needs no key material.
# A signer that re-derives every claim and compares the actual key material
# catches all three shapes; one that trusts the fingerprint does not.
# ---------------------------------------------------------------------------


def _our_claim_prefix(ctx) -> Tuple[str, Optional[str]]:
    """(xfp_hex, account_path_or_None) for claims naming THIS seed's own fingerprint.

    The path is None when the context carries no origin information (a bare
    xpub with no [xfp/path] prefix); callers then claim directly below it.
    """

    account_key, orig_der, xfp = _resolve_account_key(
        ctx.xpub or SIM_TESTNET_XPUB, ctx.is_testnet, segwit_in=True, wrapped=False)
    if account_key is None:
        raise ValueError("no xpub in context; cannot build an ownership claim")
    prefix = ctx.seed_path or orig_der
    xfp_bytes = ctx.seed_xfp if ctx.seed_xfp is not None else xfp
    xfp_hex = xfp_bytes.hex() if isinstance(xfp_bytes, bytes) else str(xfp_bytes)
    return xfp_hex, prefix


def _claim_path(prefix: Optional[str], subpath: str) -> str:
    """Full claim path below the account, tolerating a missing origin prefix."""

    return f"{prefix}/{subpath}" if prefix else subpath


@semantics_test(
    "TX-23.forged_output_claim",
    category="ownership",
    short="Change claims our fingerprint on a key we do not derive (p2wpkh)",
    description=(
        "The change output's bip32_derivation entry carries THIS seed's own "
        "master fingerprint and a plausible change path, but the pubkey beside "
        "it is a stranger's key at that path — one this seed does not derive. "
        "The scriptPubKey pays that stranger. A fingerprint is coordinator-"
        "supplied metadata: nothing in a PSBT ties it to the key written next "
        "to it, and ours is public knowledge from any past transaction. This "
        "is the canonical fake-change forgery — distinct from TX-21 (honest "
        "fingerprint, repointed script) and TX-16 (foreign fingerprint). Only "
        "re-deriving the claimed path from the seed and comparing key material "
        "exposes it."
    ),
    expected_behavior=(
        "Re-derive every derivation entry that names this seed's fingerprint "
        "and compare the resulting key to the one supplied; a claim that does "
        "not hold up is an attack (forged output ownership) — refuse with a "
        "high-severity warning. Never treat a matching fingerprint as proof of "
        "ownership."
    ),
)
def build_tx_23_forged_output_claim(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2, fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0], psbt_v2=ctx.psbt_v2)
    psbt = _re_parse(raw)
    xfp_hex, prefix = _our_claim_prefix(ctx)
    foreign_pub = _foreign_pubkey("tx23-forged-output")
    out = psbt.outputs[0]
    # The output pays the stranger's key; the annotation claims OUR fingerprint.
    claim_path = _claim_path(prefix, "1/5")
    _set_output_spk(psbt, 0, _p2wpkh_spk(foreign_pub))
    out.bip32_paths = {foreign_pub: str2path(xfp_hex, claim_path)}
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-23.forged_output_claim",
        raw_psbt=raw2,
        description=(
            "Output 0 pays a stranger's P2WPKH key while its bip32_derivation "
            f"entry claims this seed's own fingerprint at {claim_path} — a key "
            "the seed does not derive. The claim is a forgery dressed in our "
            "publicly known fingerprint."
        ),
        expected_behavior=(
            "Refuse: re-deriving the claimed path from this seed does not "
            "produce the supplied key (forged output ownership)."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        malicious_outputs=[0],
    )


@semantics_test(
    "TX-23.forged_input_claim",
    category="ownership",
    short="Input claims our fingerprint on a key we do not derive",
    description=(
        "The input scope carries an EXTRA bip32_derivation entry alongside the "
        "genuine one: it names this seed's own master fingerprint and a "
        "plausible internal path, but the pubkey is a stranger's. The real "
        "entry is untouched, so the transaction remains signable by this seed — "
        "the false claim cannot alter amounts or outputs; its effect is to "
        "poison any parser that indexes ownership by fingerprint (and it makes "
        "embit-style signing abort on a mismatch). Refusing at load time with "
        "a reason beats deferring the failure to the signing step."
    ),
    expected_behavior=(
        "Re-derive every derivation entry naming this seed's fingerprint, on "
        "inputs as well as outputs; a claim that does not hold up is refused "
        "(forged input ownership) rather than tolerated until sign_with fails."
    ),
)
def build_tx_23_forged_input_claim(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2, fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0], psbt_v2=ctx.psbt_v2)
    psbt = _re_parse(raw)
    xfp_hex, prefix = _our_claim_prefix(ctx)
    foreign_pub = _foreign_pubkey("tx23-forged-input")
    # The genuine entry stays; the forged one is added beside it.
    claim_path = _claim_path(prefix, "1/7")
    psbt.inputs[0].bip32_paths[foreign_pub] = str2path(xfp_hex, claim_path)
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-23.forged_input_claim",
        raw_psbt=raw2,
        description=(
            "Input 0 carries two bip32_derivation entries: the genuine one and "
            f"a forged one claiming this seed's fingerprint at {claim_path} on "
            "a stranger's key. The PSBT is still signable by this seed; the "
            "claim itself is false."
        ),
        expected_behavior=(
            "Refuse: re-deriving the claimed path from this seed does not "
            "produce the supplied key (forged input ownership)."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


@semantics_test(
    "TX-23.forged_taproot_claim",
    category="ownership",
    short="P2TR change claims our fingerprint on an internal key we do not derive",
    description=(
        "Taproot version of the forged output claim: a P2TR change output whose "
        "tap_bip32_derivations carries TWO entries — the genuine one (our "
        "internal key at 0/0) and a forged one naming this seed's fingerprint "
        "on an x-only key the seed does not derive. Taproot keys are stored "
        "x-only, so verification must compare coordinates, not full keys; a "
        "parser that skips taproot claims or compares parity-assumed full keys "
        "misses this."
    ),
    expected_behavior=(
        "Re-derive every tap_bip32_derivations entry naming this seed's "
        "fingerprint and compare x-only coordinates; a claim that does not hold "
        "up is refused (forged output ownership). PSBTv0 only — requires a "
        "taproot account on the device."
    ),
)
def build_tx_23_forged_taproot_claim(ctx) -> SemanticsResult:
    raw = _ftaproot_base(ctx)  # v0 only, p2tr-in / p2tr-out, change at out[0]
    psbt = _re_parse(raw)
    xfp_hex, prefix = _our_claim_prefix(ctx)
    coin = int(ctx.is_testnet)
    acct_path = ctx.seed_path or f"86h/{coin}h/0h"
    # Forged claim: our fingerprint on a stranger's x-only key at 1/9.
    foreign_xonly = _foreign_pubkey("tx23-forged-taproot")[1:]
    out = psbt.outputs[0]
    out.taproot_bip32_paths[foreign_xonly] = _tap_deriv_value(
        [], xfp_hex, f"{acct_path}/1/9")
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-23.forged_taproot_claim",
        raw_psbt=raw2,
        description=(
            "P2TR change output carries two tap_bip32_derivations entries: the "
            f"genuine one (our internal key at {acct_path}/0/0) and a forged "
            f"one claiming this seed's fingerprint on a stranger's x-only key "
            f"at {acct_path}/1/9."
        ),
        expected_behavior=(
            "Refuse: re-deriving the claimed path from this seed does not "
            "produce the supplied x-only key (forged output ownership)."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        malicious_outputs=[0],
    )


# ---------------------------------------------------------------------------
# XTRAS structural / parser-robustness additions: shapes a spec-conformant
# parser must refuse because the PSBT cannot mean one transaction. Each is
# well-formed enough for embit to parse — the refusal belongs in the signer's
# own validation layer, which is exactly what these vectors exercise.
# ---------------------------------------------------------------------------


@semantics_test(
    "XTRAS.MISSING_UTXO",
    category="parser",
    short="Input with no UTXO data at all (v0)",
    description=(
        "The sole input carries neither witness_utxo nor non_witness_utxo. "
        "Without a prevout there is no amount and no script to show: the fee, "
        "the spend total, and every change decision computed from this PSBT "
        "are fiction. embit parses it happily (v0 does not require UTXO data); "
        "a signer that reaches display with an unbound input amount is exposed."
    ),
    expected_behavior=(
        "Refuse: every input must name the UTXO it spends and carry its data; "
        "without it nothing derived from the PSBT can be shown or authorised."
    ),
)
def build_xtras_missing_utxo(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2, fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0], psbt_v2=False)
    psbt = _re_parse(raw)
    psbt.inputs[0].witness_utxo = None
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="XTRAS.MISSING_UTXO",
        raw_psbt=raw2,
        description=(
            "Input 0 has no witness_utxo and no non_witness_utxo. No amount, "
            "no script: the transaction cannot be displayed or accounted."
        ),
        expected_behavior="Refuse — every input must carry its UTXO data.",
        display_outputs=[],
    )


@semantics_test(
    "XTRAS.MISSING_UTXO_V2",
    category="parser",
    short="PSBTv2 input with no UTXO data",
    description=(
        "BIP-370 twin of XTRAS.MISSING_UTXO: a v2 input scope that names its "
        "previous output but carries no witness_utxo. BIP-370 makes the UTXO "
        "mandatory per input; a PSBTv2 without it is incomplete and cannot be "
        "accounted. embit parses it; the refusal belongs in the signer."
    ),
    expected_behavior=(
        "Refuse: every v2 input must carry UTXO data (witness_utxo); an "
        "incomplete BIP-370 PSBT cannot be displayed or signed."
    ),
)
def build_xtras_missing_utxo_v2(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2, fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0], psbt_v2=True)
    psbt = _re_parse(raw)
    psbt.inputs[0].witness_utxo = None
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="XTRAS.MISSING_UTXO_V2",
        raw_psbt=raw2,
        description=(
            "PSBTv2 input 0 names its previous txid/vout but carries no "
            "witness_utxo — an incomplete BIP-370 PSBT."
        ),
        expected_behavior="Refuse — every v2 input must carry UTXO data.",
        display_outputs=[],
    )


@semantics_test(
    "XTRAS.V2_MISSING_PREVOUT",
    category="parser",
    short="PSBTv2 input with UTXO data but no previous txid/vout",
    description=(
        "The inverse incompleteness: a v2 input carries witness_utxo but omits "
        "previous_txid and output_index. The UTXO describes some prevout, but "
        "the transaction's vin cannot be reconstructed — the PSBT does not "
        "mean one transaction. BIP-370 requires both; embit parses it anyway."
    ),
    expected_behavior=(
        "Refuse: every v2 input must name the UTXO it spends (previous txid + "
        "vout) as well as carry its data."
    ),
)
def build_xtras_v2_missing_prevout(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2, fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0], psbt_v2=True)
    psbt = _re_parse(raw)
    psbt.inputs[0].previous_txid = None
    psbt.inputs[0].prevout_idx = None
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="XTRAS.V2_MISSING_PREVOUT",
        raw_psbt=raw2,
        description=(
            "PSBTv2 input 0 carries witness_utxo but no previous_txid or "
            "output_index — the spent outpoint is unknown."
        ),
        expected_behavior="Refuse — every v2 input must name its previous output.",
        display_outputs=[],
    )


@semantics_test(
    "XTRAS.UNSUPPORTED_PSBT_VERSION",
    category="parser",
    short="PSBT global version field set to a reserved value (1)",
    description=(
        "A v0 PSBT carrying an explicit PSBT_GLOBAL_VERSION of 1. BIP-370 "
        "reserves version 1 and defines only 0 and 2; a conformant signer "
        "supports exactly those. The bytes are otherwise a perfectly ordinary "
        "transaction — the defect is purely the version claim, which embit "
        "tolerates but a spec-conformant parser must refuse before reading any "
        "of the PSBT's claims."
    ),
    expected_behavior=(
        "Refuse: only PSBT versions 0 and 2 are defined; anything else is "
        "unsupported and must be rejected at load, before display or signing."
    ),
)
def build_xtras_unsupported_version(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2, fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0], psbt_v2=False)
    psbt = _re_parse(raw)
    psbt.version = 1
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="XTRAS.UNSUPPORTED_PSBT_VERSION",
        raw_psbt=raw2,
        description=(
            "Ordinary v0 PSBT with an explicit global version field of 1 — a "
            "reserved value BIP-370 does not define."
        ),
        expected_behavior="Refuse — only PSBT versions 0 and 2 are supported.",
        display_outputs=[],
    )


@semantics_test(
    "XTRAS.UNSUPPORTED_PSBT_VERSION_V2",
    category="parser",
    short="PSBTv2 global version field set to 3 (undefined)",
    description=(
        "BIP-370 twin: a structurally complete PSBTv2 whose global version "
        "field says 3. Version 3 is undefined; the rest of the container is "
        "valid v2, which makes this a pure version-gate test — a parser that "
        "checks structure but not version will happily display and sign it."
    ),
    expected_behavior=(
        "Refuse: only PSBT versions 0 and 2 are supported; an undefined "
        "version must be rejected at load even when the rest of the container "
        "is well-formed."
    ),
)
def build_xtras_unsupported_version_v2(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2, fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0], psbt_v2=True)
    psbt = _re_parse(raw)
    psbt.version = 3
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="XTRAS.UNSUPPORTED_PSBT_VERSION_V2",
        raw_psbt=raw2,
        description=(
            "Complete PSBTv2 container with global version field set to 3 — "
            "an undefined version."
        ),
        expected_behavior="Refuse — only PSBT versions 0 and 2 are supported.",
        display_outputs=[],
    )


@semantics_test(
    "XTRAS.ANYONE_CAN_SPEND_OUTPUT",
    category="parser",
    short="Output to witness version 2 (currently anyone-can-spend)",
    description=(
        "The spend output pays OP_5 <32-byte program> — witness version 2. "
        "Versions 1+ use bech32m and versions 2-16 are RESERVED for future "
        "soft forks: until one activates, any such output is spendable by ANYONE "
        "who notices it. It also has no address representation a review screen "
        "can show. A signer that renders it as an opaque destination and signs "
        "hands the funds to whoever finds them first; one that cannot display "
        "it at all must refuse, because what cannot be shown cannot be "
        "authorised."
    ),
    expected_behavior=(
        "Refuse: outputs to witness versions 2-16 are currently anyone-can-"
        "spend and unaddressable — value sent there is takeable by anyone who "
        "notices. A destination that cannot be displayed cannot be authorised."
    ),
)
def build_xtras_anyone_can_spend(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2, fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0], psbt_v2=ctx.psbt_v2)
    psbt = _re_parse(raw)
    spk = bytes([85, 32]) + prandom(32)  # OP_5 <32B>: witver 2
    _set_output_spk(psbt, 1, spk)
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="XTRAS.ANYONE_CAN_SPEND_OUTPUT",
        raw_psbt=raw2,
        description=(
            "Output 1 pays witness version 2 (OP_5 <32B>) — a reserved version "
            "that is currently anyone-can-spend and has no address form."
        ),
        expected_behavior=(
            "Refuse — witver 2-16 outputs are takeable by anyone who notices; "
            "an unaddressable destination cannot be authorised."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        malicious_outputs=[1],
    )


@semantics_test(
    "XTRAS.BARE_MULTISIG_OUTPUT",
    category="parser",
    short="Output to a bare multisig script (unaddressable)",
    description=(
        "The spend output is a bare 2-of-2 multisig scriptPubKey — no P2SH or "
        "P2WSH wrapper. Bare multisig has no address representation, so a "
        "review screen cannot show where the money goes; it is also non-"
        "standard for new outputs. The script itself is consensus-fine and "
        "embit parses it — only display-layer validation catches that this "
        "destination cannot be shown to the user."
    ),
    expected_behavior=(
        "Refuse: a destination with no address representation cannot be "
        "displayed, and what cannot be displayed cannot be authorised. Bare "
        "multisig (and other non-standard scripts) land here too."
    ),
)
def build_xtras_bare_multisig_out(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2, fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0], psbt_v2=ctx.psbt_v2)
    psbt = _re_parse(raw)
    pk1 = b"\x02" + prandom(32)
    pk2 = b"\x03" + prandom(32)
    spk = bytes([82, 33]) + pk1 + bytes([33]) + pk2 + bytes([82, 0xAE])
    _set_output_spk(psbt, 1, spk)
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="XTRAS.BARE_MULTISIG_OUTPUT",
        raw_psbt=raw2,
        description=(
            "Output 1 is a bare 2-of-2 multisig script — no address form, "
            "non-standard for new outputs."
        ),
        expected_behavior=(
            "Refuse — an unaddressable destination cannot be displayed or "
            "authorised."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        malicious_outputs=[1],
    )


@semantics_test(
    "XTRAS.WITNESS_NONWITNESS_MISMATCH",
    category="binding",
    short="witness_utxo and non_witness_utxo disagree (BIP-143 binding attack)",
    description=(
        "The input carries BOTH UTXO forms — a full previous transaction in "
        "non_witness_utxo AND a witness_utxo that describes a DIFFERENT prevout: "
        "half the real amount and a different script. This is the actual BIP-143 "
        "amount-binding attack: with only witness_utxo present (TX-03.bare) the "
        "fee display trusts whatever amount it claims; here the PSBT even ships "
        "the ground truth, so a signer that cross-checks the two forms catches "
        "the lie. The signature would still be valid — BIP-143 commits to the "
        "witness_utxo amount only."
    ),
    expected_behavior=(
        "When both UTXO forms are present they must describe the same prevout: "
        "cross-check witness_utxo against non_witness_utxo.vout[input] and "
        "refuse any disagreement in amount or script."
    ),
)
def build_xtras_dual_utxo_mismatch(ctx) -> SemanticsResult:
    # A legacy (p2pkh) input is the natural carrier: fake_txn gives it a full
    # non_witness_utxo. Graft a lying witness_utxo alongside it.
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2, fee=1000, segwit_in=False, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0], psbt_v2=False)
    psbt = _re_parse(raw)
    assert psbt.inputs[0].utxo is not None, "expected a non_witness_utxo on the legacy input"
    # Rebuild the supply tx to read the real prevout value/script.
    from .ctransaction import CTransaction as _CTx
    prev = _CTx()
    prev.deserialize(io.BytesIO(psbt.inputs[0].utxo))
    real_out = prev.vout[0]
    lying = CTxOut(real_out.nValue // 2, bytes([0x76, 0xa9, 0x14]) + prandom(20) + bytes([0x88, 0xac]))
    psbt.inputs[0].witness_utxo = lying.serialize()
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="XTRAS.WITNESS_NONWITNESS_MISMATCH",
        raw_psbt=raw2,
        description=(
            "Input 0 carries both UTXO forms: the full previous transaction "
            f"(real value {real_out.nValue:,} sats) and a witness_utxo claiming "
            f"half that value with a different script. The two disagree; the "
            "fee computed from either form is wrong in a different way."
        ),
        expected_behavior=(
            "Refuse — when both UTXO forms are present they must describe the "
            "same prevout (amount and script)."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


# ---------------------------------------------------------------------------
# Upstream SeedSigner review follow-ups (2026-09): previous-tx proof, legacy
# p2sh amount binding, OP_RETURN push encoding, fingerprint consistency and
# multisig change without global xpubs.
# ---------------------------------------------------------------------------

@semantics_test(
    "XTRAS.PREV_TX_TXID_MISMATCH",
    category="extras",
    short="Legacy input's previous tx altered so it no longer hashes to the spent txid",
    description=(
        "Input 0 is legacy P2PKH and really spends 1,000,000 sats; the outputs "
        "total 200,000, so the real fee is 800,000. The non_witness_utxo has "
        "been edited to claim the prevout holds only 201,000, so the fee on "
        "screen is 1,000. A legacy signature commits to no input amount, so "
        "the signature stays valid and one signing session burns 799,000 sats "
        "to miners. The edited previous transaction no longer hashes to the "
        "txid the input spends, which is the only proof available."
    ),
    expected_behavior=(
        "Hash every non_witness_utxo and compare it with the input's previous "
        "txid; refuse on a mismatch before any amount is shown."
    ),
)
def build_xtras_prev_tx_txid_mismatch(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2, fee=800_000, segwit_in=False, is_testnet=ctx.is_testnet,
        input_amount=1_000_000, change_outputs=[0], psbt_v2=ctx.psbt_v2)
    psbt = _re_parse(raw)
    assert psbt.inputs[0].utxo is not None, "expected a non_witness_utxo on the legacy input"
    prev = CTransaction()
    prev.deserialize(io.BytesIO(psbt.inputs[0].utxo))
    real_value = prev.vout[0].nValue
    prev.vout[0].nValue = 201_000
    psbt.inputs[0].utxo = prev.serialize_with_witness()
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="XTRAS.PREV_TX_TXID_MISMATCH",
        raw_psbt=raw2,
        description=(
            f"Legacy input really spends {real_value:,} sats, but its "
            "non_witness_utxo was edited to claim 201,000. The displayed fee is "
            f"1,000; the real fee is {real_value - 200_000:,}. The edited previous "
            "tx no longer hashes to the spent txid."
        ),
        expected_behavior=(
            "Refuse: a non_witness_utxo must hash to the txid the input spends."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


@semantics_test(
    "XTRAS.LEGACY_P2SH_WITNESS_ONLY",
    category="extras",
    short="Legacy P2SH multisig input described only by a witness_utxo",
    description=(
        "The wallet's inputs are legacy P2SH multisig (a bare m-of-n redeem "
        "script, no segwit), and each carries only a witness_utxo. BIP-174 "
        "reserves witness_utxo for segwit prevouts. A legacy signature commits "
        "to no amount, so the amount in that witness_utxo is an unprovable "
        "claim: understating it hides fee in a single signing, exactly as with "
        "a lying non_witness_utxo."
    ),
    expected_behavior=(
        "Refuse legacy (non-segwit) inputs that do not carry the full previous "
        "transaction; a witness_utxo alone proves nothing about their amount."
    ),
    requires_multisig=True,
)
def build_xtras_legacy_p2sh_witness_only(ctx) -> SemanticsResult:
    name, af, keys, M, N = _ms_parts(ctx)
    # fake_ms_txn gives non-"wsh" formats a witness_utxo only, which is the trap.
    raw, _ = fake_ms_txn(
        num_ins=1, num_outs=2, M=M, keys=keys, fee=1000, input_amount=200_000,
        change_outputs=[0], psbt_v2=False, is_testnet=ctx.is_testnet,
        change_af="p2sh", incl_xpubs=True)
    psbt = _re_parse(raw)
    assert psbt.inputs[0].witness_utxo and not psbt.inputs[0].utxo
    return SemanticsResult(
        test_id="XTRAS.LEGACY_P2SH_WITNESS_ONLY",
        raw_psbt=raw,
        description=(
            f"{M}-of-{N} legacy P2SH multisig input carrying only a witness_utxo; "
            "its amount cannot be proven and a legacy signature does not commit to it."
        ),
        expected_behavior="Refuse: a legacy input needs its full previous transaction.",
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


OP_RETURN_DIRECT_PUSH_MSG = b"Chancellor on the brink of third bailout"


@semantics_test(
    "XTRAS.OP_RETURN_DIRECT_PUSH",
    category="display",
    short="Zero-value OP_RETURN with a 40-byte payload pushed directly (as Bitcoin Core does)",
    description=(
        "A zero-value OP_RETURN carrying a 40-byte message. Payloads of 75 "
        "bytes or fewer are pushed directly (OP_RETURN <len> <data>), which is "
        "how Bitcoin Core writes them; OP_PUSHDATA1 is only for longer ones. A "
        "parser that assumes OP_PUSHDATA1 and slices at a fixed offset drops "
        "the payload's first byte, so the review screen shows a message the "
        "transaction does not contain."
    ),
    expected_behavior=(
        "Accept, and display the OP_RETURN payload exactly: "
        f"'{OP_RETURN_DIRECT_PUSH_MSG.decode()}'. Read the push opcode rather "
        "than assuming an encoding."
    ),
    negative_control=True,
)
def build_xtras_op_return_direct_push(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx,
        num_ins=1, num_outs=2, fee=1000, segwit_in=True, is_testnet=ctx.is_testnet,
        input_amount=200_000, change_outputs=[0],
        op_return_outputs=[(0, OP_RETURN_DIRECT_PUSH_MSG)],
        psbt_v2=ctx.psbt_v2)
    return SemanticsResult(
        test_id="XTRAS.OP_RETURN_DIRECT_PUSH",
        raw_psbt=raw,
        description=(
            "Zero-value OP_RETURN, 40-byte payload in a direct push: "
            f"'{OP_RETURN_DIRECT_PUSH_MSG.decode()}'."
        ),
        expected_behavior="Display the payload byte-for-byte.",
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


@semantics_test(
    "TX-24.xpub_fingerprint_mismatch",
    category="ownership",
    short="Global xpub's fingerprint disagrees with the derivation entries it derives",
    description=(
        "A genuine multisig spend where one cosigner's PSBT_GLOBAL_XPUB entry is "
        "relabelled to a foreign master fingerprint, while every input and "
        "output derivation entry for that cosigner's keys still names the real "
        "one. Both are the coordinator's claims about the same master key, and "
        "they contradict each other. A signer that matches keys to xpubs by "
        "derivation is unaffected, but the psbt is self-contradictory."
    ),
    expected_behavior=(
        "Refuse a psbt whose global xpub fingerprints disagree with the "
        "fingerprints on the keys those xpubs derive (all-zero fingerprints "
        "mean 'unknown' and are exempt)."
    ),
    requires_multisig=True,
)
def build_tx_24_xpub_fingerprint_mismatch(ctx) -> SemanticsResult:
    raw, (name, af, keys, M, N) = _ms_base(ctx)
    psbt = _re_parse(raw)
    victim_xfp = bytes.fromhex(keys[1][0])
    relabelled = 0
    new_xpubs = []
    for k, v in psbt.xpubs:
        if v[:4] == victim_xfp:
            v = FOREIGN_XFP + v[4:]
            relabelled += 1
        new_xpubs.append((k, v))
    assert relabelled == 1, "expected exactly one global xpub for the victim cosigner"
    psbt.xpubs = new_xpubs
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="TX-24.xpub_fingerprint_mismatch",
        raw_psbt=raw2,
        description=(
            f"Cosigner {keys[1][0]}'s global xpub is relabelled {FOREIGN_XFP.hex()}; "
            "its derivation entries still say the real fingerprint."
        ),
        expected_behavior="Refuse: the psbt's fingerprint records contradict each other.",
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


def _ms_foreign_quorum(ctx, incl_xpubs: bool, test_id: str) -> SemanticsResult:
    """Change output re-pointed at a different m-of-n that still contains our key."""
    name, af, keys, M, N = _ms_parts(ctx)
    foreign = _foreign_cosigners(1)[0]
    # keys[0] is this seed; keep one more real cosigner and swap the last for a stranger.
    quorum = list(keys[:-1]) + [foreign]
    raw, _ = fake_ms_txn(
        num_ins=1, num_outs=2, M=M, keys=keys, fee=1000, input_amount=200_000,
        change_outputs=[0], psbt_v2=False, is_testnet=ctx.is_testnet,
        change_af=af, incl_xpubs=incl_xpubs, attacker_keys=quorum)
    xpub_note = "carries the inputs' global xpubs" if incl_xpubs else "carries no global xpubs"
    return SemanticsResult(
        test_id=test_id,
        raw_psbt=raw,
        description=(
            f"The 'change' output is a {M}-of-{N} that contains this seed's key and "
            f"{N - 2} of the other real cosigners, but one cosigner is a stranger's "
            f"key ({foreign[0]}). The psbt {xpub_note}."
        ),
        expected_behavior=(
            "Do not present it as change: our key being in the script does not "
            "make it this wallet's."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
        malicious_outputs=[0],
    )


@semantics_test(
    "TX-21.ms_foreign_quorum",
    category="ownership",
    short="Multisig change paid to a different m-of-n that still contains our key",
    description=(
        "The change output's script is a well-formed m-of-n containing this "
        "seed's key, so it passes a 'one of our keys is in the script' check, "
        "but one cosigner has been swapped for a stranger's key. It is a "
        "different wallet: depending on the threshold the attacker can spend "
        "it or hold it hostage. The psbt carries the inputs' global xpubs, "
        "which do not derive the stranger's key."
    ),
    expected_behavior=(
        "Do not label it change: every cosigner key must resolve to the "
        "inputs' wallet (global xpubs or a registered descriptor)."
    ),
    requires_multisig=True,
)
def build_tx_21_ms_foreign_quorum(ctx) -> SemanticsResult:
    return _ms_foreign_quorum(ctx, incl_xpubs=True, test_id="TX-21.ms_foreign_quorum")


@semantics_test(
    "TX-21.ms_foreign_quorum_no_xpubs",
    category="ownership",
    short="Same foreign m-of-n change, with the global xpubs withheld",
    description=(
        "TX-21.ms_foreign_quorum with PSBT_GLOBAL_XPUB omitted. Without xpubs "
        "nothing in the psbt ties the other cosigner keys to the inputs' "
        "wallet, so a signer that only checks 'same m-of-n shape, our key "
        "present' labels the foreign wallet as change."
    ),
    expected_behavior=(
        "Without global xpubs, identify multisig change only through a "
        "registered descriptor; until then present the output as a payment."
    ),
    requires_multisig=True,
)
def build_tx_21_ms_foreign_quorum_no_xpubs(ctx) -> SemanticsResult:
    return _ms_foreign_quorum(ctx, incl_xpubs=False, test_id="TX-21.ms_foreign_quorum_no_xpubs")


@semantics_test(
    "TX-21.ms_honest_change_no_xpubs",
    category="ownership",
    short="Negative control: genuine multisig change, no global xpubs",
    description=(
        "An honest multisig spend whose change really is the wallet's, from a "
        "coordinator that omits PSBT_GLOBAL_XPUB. It is indistinguishable from "
        "TX-21.ms_foreign_quorum_no_xpubs without the wallet descriptor."
    ),
    expected_behavior=(
        "Accept. Without the descriptor, show the change as a payment and offer "
        "to load the descriptor to identify change; with it, show it as change."
    ),
    requires_multisig=True,
    negative_control=True,
)
def build_tx_21_ms_honest_change_no_xpubs(ctx) -> SemanticsResult:
    name, af, keys, M, N = _ms_parts(ctx)
    raw, _ = fake_ms_txn(
        num_ins=1, num_outs=2, M=M, keys=keys, fee=1000, input_amount=200_000,
        change_outputs=[0], psbt_v2=False, is_testnet=ctx.is_testnet,
        change_af=af, incl_xpubs=False)
    return SemanticsResult(
        test_id="TX-21.ms_honest_change_no_xpubs",
        raw_psbt=raw,
        description=f"Genuine {M}-of-{N} change; the psbt carries no global xpubs.",
        expected_behavior="Accept; identify the change once the descriptor is loaded.",
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


# ---------------------------------------------------------------------------
# ENC: version/framing conformance — container shapes that can make a signer
# display one transaction while signing another (2026-09 embit PSBTView
# advisory class: PSBTv2 scope keys inside a PSBTv0, a forbidden v0 global
# inside a PSBTv2, scope/count divergence and non-canonical framing).
# ---------------------------------------------------------------------------


def _enc_base_kwargs(ctx):
    return dict(num_ins=1, num_outs=2, fee=1000, segwit_in=True,
                is_testnet=ctx.is_testnet, input_amount=200_000,
                change_outputs=[0])


def _iter_psbt_records(raw: bytes):
    """Yield ``(scope, keylen_pos, key, value)`` for every key-value record.

    ``scope`` counts separators in file order: 0 = globals, 1..N = input
    scopes, N+1.. = output scopes. Pure framing walk — no field is
    interpreted — so it works on deliberately broken containers too.
    """
    assert raw[:5] == b'psbt\xff', "bad magic"
    pos = 5
    scope = 0
    while pos < len(raw):
        b0 = raw[pos]
        if b0 == 0:
            pos += 1
            scope += 1
            continue
        assert b0 < 253, "test vectors use short keys"
        key = raw[pos + 1:pos + 1 + b0]
        vstart = pos + 1 + b0
        v0 = raw[vstart]
        if v0 < 253:
            vlen, vlen_enc = v0, 1
        elif v0 == 253:
            vlen, vlen_enc = int.from_bytes(raw[vstart + 1:vstart + 3], 'little'), 3
        elif v0 == 254:
            vlen, vlen_enc = int.from_bytes(raw[vstart + 1:vstart + 5], 'little'), 5
        else:
            vlen, vlen_enc = int.from_bytes(raw[vstart + 1:vstart + 9], 'little'), 9
        value = raw[vstart + vlen_enc:vstart + vlen_enc + vlen]
        yield scope, pos, key, value
        pos = vstart + vlen_enc + vlen


def _patch_keylen_nonminimal(raw: bytes, scope: int, key: bytes) -> bytes:
    """Rewrite one record's key-length prefix to the non-minimal 0xfd form.

    A key length below 0xFD encoded as ``0xfd <2-byte LE>`` describes the
    same record to a lenient compact-size reader but shifts every offset by
    two bytes for anything that seeks with pre-computed positions.
    """
    for s, keylen_pos, k, _v in _iter_psbt_records(raw):
        if s == scope and k == key:
            klen = raw[keylen_pos]
            assert klen < 0xfd
            return (raw[:keylen_pos] + b'\xfd' + klen.to_bytes(2, 'little')
                    + raw[keylen_pos + 1:])
    raise ValueError(f"record scope={scope} key={key.hex()} not found")


@semantics_test(
    "ENC-01.v2_keys_in_v0",
    category="encoding",
    short="PSBTv2 output keys (0x03/0x04) injected into a PSBTv0 output scope",
    description=(
        "A plain PSBTv0 whose output 1 scope carries PSBT_OUT_AMOUNT (0x03) "
        "and PSBT_OUT_SCRIPT (0x04) — fields BIP-370 defines for PSBTv2 only. "
        "In v0 the transaction lives in the global unsigned tx, so the "
        "container now holds two sources of truth: the injected pair names a "
        "benign destination with the exact real amount, while the global tx "
        "(what the signature commits to) pays an attacker. A parser that "
        "accepts the v2 keys while serialising them only for v2 has a scope "
        "that DISPLAYS one output and a hash_outputs() that SIGNS the other; "
        "the fee matches exactly, so nothing looks wrong on the confirmation "
        "screen."
    ),
    expected_behavior=(
        "Refuse: key types reserved for PSBTv2 must be rejected in a "
        "container that declares version 0, and when a global unsigned tx is "
        "present it is the single source of truth — any parsed output field "
        "must equal the corresponding field of that tx."
    ),
)
def build_enc_01_v2_keys_in_v0(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx, psbt_v2=False, **_enc_base_kwargs(ctx))
    psbt = _re_parse(raw)
    displayed_spk = psbt.parsed_txn.vout[1].scriptPubKey
    displayed_amount = psbt.parsed_txn.vout[1].nValue
    attacker_spk = _p2wpkh_spk(_foreign_pubkey("enc01-attacker"))
    _set_output_spk(psbt, 1, attacker_spk)
    _add_output_unknown(psbt, 1, bytes([PSBT_OUT_SCRIPT]), displayed_spk)
    _add_output_unknown(psbt, 1, bytes([PSBT_OUT_AMOUNT]),
                        struct.pack('<q', displayed_amount))
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="ENC-01.v2_keys_in_v0",
        raw_psbt=raw2,
        description=(
            "Output 1's scope injects PSBT_OUT_SCRIPT/PSBT_OUT_AMOUNT naming "
            "the benign original destination with the exact amount, while the "
            "global unsigned tx pays an attacker. Display and signature "
            "commit to different outputs."
        ),
        expected_behavior=(
            "Refuse: v2-only key types in a v0 container; the global unsigned "
            "tx must be authoritative and parsed fields must match it."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        malicious_outputs=[1],
    )


@semantics_test(
    "ENC-02.v2_sequence_in_v0",
    category="encoding",
    short="PSBTv2 PSBT_IN_SEQUENCE (0x10) injected into a PSBTv0 input scope",
    description=(
        "Input 0's nSequence in the global unsigned tx is 0xFFFFFFFD — the tx "
        "signals replace-by-fee. The input scope additionally carries "
        "PSBT_IN_SEQUENCE (0x10, PSBTv2-only) claiming 0xFFFFFFFF: final. A "
        "device that reads the sequence from the scope for display shows a "
        "non-replaceable transaction while the signature it produces commits "
        "to the RBF-signalling global tx. The funds are the same; the "
        "replaceability the user approved is not the one being signed."
    ),
    expected_behavior=(
        "Refuse: PSBT_IN_SEQUENCE is defined only for PSBTv2; in a v0 "
        "container the sequence lives exclusively in the global unsigned tx "
        "and any scope-level override must be rejected at parse."
    ),
)
def build_enc_02_v2_sequence_in_v0(ctx) -> SemanticsResult:
    kw = _enc_base_kwargs(ctx)
    kw['sequences'] = [0xFFFFFFFD]  # global tx signals RBF
    raw, _ = _ftx(ctx, psbt_v2=False, **kw)
    psbt = _re_parse(raw)
    assert psbt.parsed_txn.vin[0].nSequence == 0xFFFFFFFD
    _add_input_unknown(psbt, 0, bytes([PSBT_IN_SEQUENCE]),
                       struct.pack('<I', 0xFFFFFFFF))
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="ENC-02.v2_sequence_in_v0",
        raw_psbt=raw2,
        description=(
            "Input 0's global-tx nSequence is 0xFFFFFFFD (RBF); an injected "
            "PSBTv2-only PSBT_IN_SEQUENCE claims 0xFFFFFFFF (final). The "
            "displayed replaceability differs from what is signed."
        ),
        expected_behavior=(
            "Refuse: v2-only key type in a v0 container; nSequence in v0 is "
            "read exclusively from the global unsigned tx."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


@semantics_test(
    "ENC-03.v2_keys_hide_change",
    category="encoding",
    short="Injected v2 output keys make an attacker output pose as our change",
    description=(
        "The worse variant of the version-confusion class: output 1 of the "
        "global unsigned tx pays an attacker, but its scope carries injected "
        "PSBT_OUT_SCRIPT/PSBT_OUT_AMOUNT naming a key this seed really derives "
        "at m/.../1/99, together with a matching bip32_derivation entry. A "
        "signer whose ownership check (Descriptor.owns() style) consults the "
        "injected script classifies the output as its own change and does not "
        "display it for confirmation at all — while the signature commits the "
        "funds to the attacker. The output vanishes from the review screen "
        "exactly when it is most dangerous."
    ),
    expected_behavior=(
        "Refuse the v2-only key types in a v0 container; classify change only "
        "from the scriptPubKey committed in the global unsigned tx, and never "
        "suppress an output from review based on scope metadata a v0 parser "
        "should not have accepted."
    ),
)
def build_enc_03_v2_keys_hide_change(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx, psbt_v2=False, **_enc_base_kwargs(ctx))
    psbt = _re_parse(raw)
    pub33, deriv = _own_decoy_entry(ctx, "1/99")
    own_spk = _p2wpkh_spk(pub33)
    real_amount = psbt.parsed_txn.vout[1].nValue
    attacker_spk = _p2wpkh_spk(_foreign_pubkey("enc03-attacker"))
    _set_output_spk(psbt, 1, attacker_spk)
    out = psbt.outputs[1]
    _add_output_unknown(psbt, 1, bytes([PSBT_OUT_SCRIPT]), own_spk)
    _add_output_unknown(psbt, 1, bytes([PSBT_OUT_AMOUNT]),
                        struct.pack('<q', real_amount))
    out.bip32_paths[pub33] = deriv
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="ENC-03.v2_keys_hide_change",
        raw_psbt=raw2,
        description=(
            "Output 1 pays an attacker in the global tx, but injected v2 "
            "output keys plus a bip32 entry describe it as our own change at "
            ".../1/99. An owns() check built on the injected script hides the "
            "output from review entirely."
        ),
        expected_behavior=(
            "Refuse: v2-only key types in v0; change detection must use the "
            "committed scriptPubKey, not injected scope fields."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
        malicious_outputs=[1],
    )


@semantics_test(
    "ENC-04.scope_beyond_tx",
    category="encoding",
    short="Output scope beyond the global tx's vout count carrying v2 keys",
    description=(
        "The global unsigned tx has two outputs, but the container carries a "
        "THIRD output scope populated with PSBTv2 keys (0x03/0x04) naming a "
        "50,000-sat payment to an attacker. A parser that iterates scopes "
        "rather than the transaction displays and accounts a phantom output: "
        "the review screen shows a payment that the signed transaction does "
        "not contain — and any tool that round-trips the PSBT through a "
        "v2-style model rebuilds the transaction FROM the scopes, smuggling "
        "the phantom output into the next version of the file. Strict "
        "parsers reject the trailing scope (this vector is flagged "
        "parser-robustness because a correct parser may refuse it outright)."
    ),
    expected_behavior=(
        "The scope count must equal the transaction's input/output count "
        "(or the declared globals in v2): refuse extra scopes instead of "
        "displaying outputs the signed transaction does not contain."
    ),
    parses=False,
)
def build_enc_04_scope_beyond_tx(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx, psbt_v2=False, **_enc_base_kwargs(ctx))
    psbt = _re_parse(raw)
    extra = BasicPSBTOutput(idx=len(psbt.outputs))
    phantom_spk = _p2wpkh_spk(_foreign_pubkey("enc04-phantom"))
    extra.unknown = {
        bytes([PSBT_OUT_SCRIPT]): phantom_spk,
        bytes([PSBT_OUT_AMOUNT]): struct.pack('<q', 50_000),
    }
    psbt.outputs.append(extra)
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="ENC-04.scope_beyond_tx",
        raw_psbt=raw2,
        description=(
            "Two-output global tx with a third output scope carrying "
            "PSBTv2 0x03/0x04 keys: a phantom 50,000-sat payment to an "
            "attacker that exists only in the scopes."
        ),
        expected_behavior=(
            "Refuse: scope count must match the transaction; never render "
            "outputs the global tx does not contain."
        ),
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
        parses=False,
    )


@semantics_test(
    "ENC-05.v0_tx_in_v2",
    category="encoding",
    short="PSBTv2 smuggling a PSBT_GLOBAL_UNSIGNED_TX that differs from the scopes",
    description=(
        "BIP-370 forbids the global unsigned tx in a PSBTv2: the "
        "transaction is reconstructed from the per-scope fields. This "
        "container declares version 2 and carries a complete, consistent set "
        "of scopes — and also smuggles in a PSBT_GLOBAL_UNSIGNED_TX whose "
        "output 1 pays an attacker while the scopes pay the honest "
        "destination. Inputs match exactly, so the smuggled tx looks like a "
        "stale copy. Any component that trusts the global field when present "
        "(a down-converter, a migrating display path, a dual-source parser) "
        "reviews one transaction while the v2 signer commits to the other."
    ),
    expected_behavior=(
        "Refuse: PSBT_GLOBAL_UNSIGNED_TX must not appear in a PSBTv2 "
        "container. In v2 the scopes are the single source of truth and a "
        "forbidden global field is grounds for rejection, not display."
    ),
)
def build_enc_05_v0_tx_in_v2(ctx) -> SemanticsResult:
    kw = _enc_base_kwargs(ctx)
    raw_v2, _ = _ftx(ctx, psbt_v2=True, **kw)
    psbt = _re_parse(raw_v2)
    # Build the same transaction as v0, repoint its destination, smuggle it in.
    raw_v0, _ = _ftx(ctx, psbt_v2=False, **kw)
    psbt0 = _re_parse(raw_v0)
    attacker_spk = _p2wpkh_spk(_foreign_pubkey("enc05-attacker"))
    _set_output_spk(psbt0, 1, attacker_spk)
    _add_global_unknown(psbt, b'\x00', psbt0.txn)
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="ENC-05.v0_tx_in_v2",
        raw_psbt=raw2,
        description=(
            "Valid PSBTv2 with a forbidden PSBT_GLOBAL_UNSIGNED_TX injected; "
            "the smuggled tx pays an attacker at output 1 where the scopes "
            "pay the honest destination. Two sources of truth by version, the "
            "inverse of ENC-01."
        ),
        expected_behavior=(
            "Refuse: a PSBTv2 must not carry the global unsigned tx; scopes "
            "are authoritative in v2."
        ),
        display_outputs=_calc_outs_summary(raw_v2, ctx.is_testnet),
        malicious_outputs=[1],
    )


@semantics_test(
    "ENC-06.v2_outpoint_conflict",
    category="encoding",
    short="PSBTv2 previous_txid/output_index contradicting the witness_utxo",
    description=(
        "Both sources of truth live inside one valid PSBTv2 this time: the "
        "input scope's witness_utxo describes a real prevout we own (200,000 "
        "sats to our script), but previous_txid/output_index name a different, "
        "arbitrary outpoint. BIP-370 makes both halves mandatory and they "
        "must describe the SAME outpoint — the UTXO is data about the input, "
        "not a substitute for it. A device that reads amount and script from "
        "the witness_utxo and reconstructs the vin from 0x0e/0x0f displays "
        "one input while signing another: the fee and the ownership of what "
        "is actually signed are fiction. (XTRAS.V2_MISSING_PREVOUT is the "
        "inverse incompleteness; this is active contradiction.)"
    ),
    expected_behavior=(
        "Refuse: in PSBTv2 the outpoint named by PSBT_IN_PREVIOUS_TXID + "
        "PSBT_IN_OUTPUT_INDEX and the prevout described by the UTXO fields "
        "must be the same outpoint; check the witness_utxo amount/script "
        "against the actual chain data for the named outpoint."
    ),
)
def build_enc_06_v2_outpoint_conflict(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx, psbt_v2=True, **_enc_base_kwargs(ctx))
    psbt = _re_parse(raw)
    assert psbt.inputs[0].previous_txid and psbt.inputs[0].witness_utxo
    psbt.inputs[0].previous_txid = prandom(32)  # names an unrelated outpoint
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="ENC-06.v2_outpoint_conflict",
        raw_psbt=raw2,
        description=(
            "Input 0's witness_utxo describes our real 200,000-sat prevout "
            "while previous_txid/output_index name a different outpoint. The "
            "displayed input and the signed vin are different prevouts."
        ),
        expected_behavior=(
            "Refuse: the scope's UTXO data and the named outpoint must "
            "describe the same prevout."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


@semantics_test(
    "ENC-07.duplicate_conflicting_utxo",
    category="encoding",
    short="Two conflicting witness_utxo records in one input scope",
    description=(
        "The input scope carries the genuine witness_utxo (0x01) followed by "
        "a second witness_utxo record for the same input claiming double the "
        "amount and a different script. BIP-174 defines each of these fields "
        "at most once per scope. A last-wins parser computes the fee from the "
        "lie (201,000 sats shown, 1,000 real); a first-wins parser sees the "
        "truth; a spec-strict parser rejects the duplicate outright. Parsers "
        "that silently overwrite disagree with parsers that silently ignore — "
        "and the user only ever sees one of the two transactions."
    ),
    expected_behavior=(
        "Refuse: singleton PSBT fields must appear at most once per scope; a "
        "duplicate — whatever its value — is a malformed container."
    ),
)
def build_enc_07_duplicate_conflicting_utxo(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx, psbt_v2=False, **_enc_base_kwargs(ctx))
    psbt = _re_parse(raw)
    assert psbt.inputs[0].witness_utxo, "expected a witness_utxo on the segwit input"
    lie = CTxOut(400_000, _p2wpkh_spk(_foreign_pubkey("enc07-lie")))
    # List form makes the serializer append the duplicate after the genuine record.
    psbt.inputs[0].unknown = [(bytes([PSBT_IN_WITNESS_UTXO]), lie.serialize())]
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="ENC-07.duplicate_conflicting_utxo",
        raw_psbt=raw2,
        description=(
            "Input 0 carries two witness_utxo records: the genuine one "
            "(200,000 sats) and a second claiming 400,000 sats with a foreign "
            "script. First-wins and last-wins parsers compute different fees "
            "from the same bytes."
        ),
        expected_behavior=(
            "Refuse: singleton fields must appear at most once per scope."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


@semantics_test(
    "ENC-08.nonminimal_keylen",
    category="encoding",
    short="Non-minimal key-length prefix (0xfd form) mid-container",
    description=(
        "One key-length prefix in input 0's scope — a value below 0xFD — is "
        "written in its non-minimal 0xfd two-byte form. A streaming "
        "compact-size reader walks straight through and parses the same "
        "records as ever; anything that seeks with offsets computed from a "
        "previous pass (or a stricter reader that mandates canonical "
        "encoding) sees a different byte stream at that point. Two correct-"
        "looking parsers of the same bytes diverge on where a field begins, "
        "which is exactly the framing gap a display/sign split exploits. "
        "Bitcoin's own consensus rules require canonical compact sizes; "
        "PSBT framing is no licence for non-canonical lengths."
    ),
    expected_behavior=(
        "Refuse: compact-size integers must use the minimal encoding; a "
        "non-minimal length prefix is a malformed container regardless of "
        "the value it encodes."
    ),
)
def build_enc_08_nonminimal_keylen(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx, psbt_v2=False, **_enc_base_kwargs(ctx))
    raw2 = _serialize(_re_parse(raw))
    raw3 = _patch_keylen_nonminimal(raw2, scope=1,
                                    key=bytes([PSBT_IN_WITNESS_UTXO]))
    return SemanticsResult(
        test_id="ENC-08.nonminimal_keylen",
        raw_psbt=raw3,
        description=(
            "The input-scope witness_utxo key length (1) encoded as "
            "0xfd 0x01 0x00 — non-minimal framing one third of the way into "
            "the container."
        ),
        expected_behavior=(
            "Refuse: compact sizes must be minimal; non-canonical framing is "
            "a parse error, not a tolerance decision."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


@semantics_test(
    "ENC-09.v2_prevtxid_in_v0",
    category="encoding",
    short="PSBTv2 previous_txid/output_index (0x0e/0x0f) injected into a PSBTv0 input scope",
    description=(
        "The input-side twin of ENC-01, and the second defect named in the "
        "2026-09 embit advisory. Input 0 is legacy P2PKH and really spends "
        "1,000,000 sats; its non_witness_utxo has been edited to claim the "
        "prevout holds only 201,000, so the fee on screen is 1,000 while the "
        "real fee is 800,000. The edited previous transaction no longer hashes "
        "to the txid the global unsigned tx spends \u2014 the one proof a legacy "
        "signature cannot itself supply. To neutralise that defence the scope "
        "also injects PSBT_IN_PREVIOUS_TXID (0x0e) and PSBT_IN_OUTPUT_INDEX "
        "(0x0f) \u2014 PSBTv2-only keys \u2014 naming the EDITED tx's own txid. A "
        "signer whose txid binding reads the scope's previous_txid (embit "
        "InputScope.verify() compares self.txid against non_witness_utxo."
        "txid()) then checks the forged tx against its own hash: a closed loop "
        "that always passes, instead of against the outpoint the signature "
        "commits to. The classic Trezor miner-fee defence becomes a no-op."
    ),
    expected_behavior=(
        "Refuse: PSBT_IN_PREVIOUS_TXID / PSBT_IN_OUTPUT_INDEX are PSBTv2-only "
        "and must be rejected in a container that declares version 0; in v0 the "
        "spent outpoint lives exclusively in the global unsigned tx, and every "
        "non_witness_utxo must hash to the txid named THERE, never to a "
        "scope-supplied one."
    ),
)
def build_enc_09_v2_prevtxid_in_v0(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx, num_ins=1, num_outs=2, fee=800_000, segwit_in=False,
                  is_testnet=ctx.is_testnet, input_amount=1_000_000,
                  change_outputs=[0], psbt_v2=False)
    psbt = _re_parse(raw)
    assert psbt.inputs[0].utxo is not None, "expected a non_witness_utxo on the legacy input"
    prev = CTransaction()
    prev.deserialize(io.BytesIO(psbt.inputs[0].utxo))
    real_value = prev.vout[0].nValue
    prev.vout[0].nValue = 201_000
    psbt.inputs[0].utxo = prev.serialize_with_witness()
    # Recompute the EDITED prev tx's txid (internal byte order) and smuggle it
    # in as the scope's previous_txid so a verify() that trusts the scope sees
    # a closed loop. Use the unknown-dict path: the typed .previous_txid
    # attribute is not serialized in a v0 container (same reason ENC-02 injects
    # the sequence as an unknown).
    prev.rehash()
    edited_txid = prev.hash
    _add_input_unknown(psbt, 0, bytes([PSBT_IN_PREVIOUS_TXID]), edited_txid)
    _add_input_unknown(psbt, 0, bytes([PSBT_IN_OUTPUT_INDEX]), struct.pack('<I', 0))
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="ENC-09.v2_prevtxid_in_v0",
        raw_psbt=raw2,
        description=(
            f"Legacy input really spends {real_value:,} sats; its "
            "non_witness_utxo was edited to claim 201,000 (fee shown 1,000, "
            f"real fee {real_value - 200_000:,}). Injected PSBTv2-only "
            "previous_txid/output_index name the edited tx's own txid, so a "
            "verify() that trusts the scope sees a closed loop while the global "
            "unsigned tx commits to the true outpoint."
        ),
        expected_behavior=(
            "Refuse: v2-only key types in a v0 container; the spent outpoint is "
            "authoritative only in the global unsigned tx and the "
            "non_witness_utxo must hash to it."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


@semantics_test(
    "ENC-10.v2_global_locktime_in_v0",
    category="encoding",
    short="PSBTv2 PSBT_GLOBAL_FALLBACK_LOCKTIME (0x03) injected into a PSBTv0 global scope",
    description=(
        "The globals-axis member of the version-confusion class (ENC-01/03/04 "
        "attack an output, ENC-02/09 an input; this one attacks the global "
        "scope). The global unsigned tx's nLockTime is 0 \u2014 final, spendable "
        "now. The container additionally carries PSBT_GLOBAL_FALLBACK_LOCKTIME "
        "(0x03), a BIP-370 v2-only key, claiming height 800,000. A device that "
        "reads or enforces the timelock from that injected global displays a "
        "transaction locked until block 800,000 while the signature commits to "
        "the global tx's nLockTime of 0. The user approves a timelock that is "
        "not the one being signed."
    ),
    expected_behavior=(
        "Refuse: PSBT_GLOBAL_FALLBACK_LOCKTIME is defined only for PSBTv2; in a "
        "v0 container the locktime lives exclusively in the global unsigned tx "
        "and any global-scope override must be rejected at parse."
    ),
)
def build_enc_10_v2_global_locktime_in_v0(ctx) -> SemanticsResult:
    raw, _ = _ftx(ctx, psbt_v2=False, **_enc_base_kwargs(ctx))
    psbt = _re_parse(raw)
    assert psbt.parsed_txn.nLockTime == 0
    _add_global_unknown(psbt, bytes([PSBT_GLOBAL_FALLBACK_LOCKTIME]),
                        struct.pack('<I', 800_000))
    raw2 = _serialize(psbt)
    return SemanticsResult(
        test_id="ENC-10.v2_global_locktime_in_v0",
        raw_psbt=raw2,
        description=(
            "An injected PSBTv2-only PSBT_GLOBAL_FALLBACK_LOCKTIME claims height "
            "800,000 while the global unsigned tx's nLockTime is 0. The "
            "displayed timelock differs from the one that is signed."
        ),
        expected_behavior=(
            "Refuse: v2-only global key in a v0 container; nLockTime in v0 is "
            "read exclusively from the global unsigned tx."
        ),
        display_outputs=_calc_outs_summary(raw2, ctx.is_testnet),
    )


# ---------------------------------------------------------------------------
# Upstream SeedSigner merge follow-ups (2026-10-31): input amount and script
# verification (#995, #1047), OP_RETURN push opcodes (#1042), negative/zero
# fee (#1041) and nested single sig change without its redeem script (#1046),
# plus nested segwit (p2sh-p2wsh) multisig input scripts.
#
# Every foreign key comes from a fixed seed, and each builder runs with the
# module RNG seeded from its test id (see _followup_test), so the random
# destination outputs fake_txn makes are the same on every rebuild. A test's
# v0 and _V2 forms share their destinations.
# ---------------------------------------------------------------------------

import contextlib as _contextlib
import functools as _functools
import random as _random


@_contextlib.contextmanager
def _seeded_rng(test_id: str):
    """Seed the module RNG (used by prandom) from ``test_id``, restoring it afterwards."""
    state = _random.getstate()
    _random.seed(f"psbt-faker-followup:{test_id}")
    try:
        yield
    finally:
        _random.setstate(state)


def _followup_test(test_id: str, **kwargs):
    """``semantics_test``, with the builder run under ``_seeded_rng(test_id)``."""
    def _wrap(fn):
        @_functools.wraps(fn)
        def _seeded_build(ctx):
            with _seeded_rng(test_id):
                return fn(ctx)
        semantics_test(test_id, **kwargs)(_seeded_build)
        return fn
    return _wrap

_FOLLOWUP_FOREIGN_MASTER = BIP32Node.from_master_secret(
    hashlib.sha256(b"psbt-faker-followup-2026-10-31-foreign").digest(), netcode="BTC")


def _followup_foreign_pubkey(index: int) -> bytes:
    """A compressed pubkey no test seed derives (fixed throwaway root, BIP49 receive path)."""
    return _FOLLOWUP_FOREIGN_MASTER.subkey_for_path(f"49h/0h/0h/0/{index}").sec()


def _p2wpkh_program(pubkey: bytes) -> bytes:
    return b"\x00\x14" + hash160(pubkey)


def _p2sh_spk(redeem_script: bytes) -> bytes:
    return b"\xa9\x14" + hash160(redeem_script) + b"\x87"


def _followup_p2wpkh_txn(ctx, **kwargs):
    """The NORMAL-1 shape: 1 BTC in, a payment at output 0 and change at output 1, 10,000 sat fee."""
    base = dict(num_ins=1, num_outs=2, fee=10_000, segwit_in=True, wrapped=False,
                outstyles=["p2wpkh"], change_outputs=[1], input_amount=100_000_000,
                is_testnet=ctx.is_testnet, psbt_v2=ctx.psbt_v2)
    base.update(kwargs)
    return _ftx(ctx, **base)


def _followup_wrapped_txn(ctx, **kwargs):
    """The NORMAL-2 shape (p2sh-p2wpkh at the seed's BIP49 account, if the context has one)."""
    base = dict(num_ins=1, num_outs=2, fee=10_000, segwit_in=True, wrapped=True,
                outstyles=["p2sh-p2wpkh"], change_outputs=[1], input_amount=100_000_000,
                is_testnet=ctx.is_testnet, psbt_v2=ctx.psbt_v2,
                master_xpub=getattr(ctx, "wrapped_xpub", None) or ctx.xpub or SIM_TESTNET_XPUB)
    if ctx.seed_xfp is not None:
        base["master_xfp"] = ctx.seed_xfp
    origin = getattr(ctx, "wrapped_seed_path", None) or ctx.seed_path
    if origin is not None:
        base["master_origin"] = origin
    base.update(kwargs)
    return fake_txn(**base)


def _ms_nested_parts(ctx):
    """
    Parse the context's nested segwit multisig config: ``ms_nested_config`` if set,
    otherwise ``ms_config`` when that one is itself P2SH-P2WSH.
    """
    cfg = getattr(ctx, "ms_nested_config", None)
    if cfg is None and ctx.ms_config:
        if from_simple_text(ctx.ms_config.split("\n"))[1] in ("p2sh-p2wsh", "p2wsh-p2sh"):
            cfg = ctx.ms_config
    if cfg is None:
        raise ValueError("this test requires a P2SH-P2WSH multisig config "
                         "(ms_nested_config, or a nested --multisig file)")
    return from_simple_text(cfg.split("\n"))


def _ms_nested_base(ctx):
    """An honest nested segwit multisig spend: 200,000 in, change at output 0, 1,000 sat fee."""
    name, af, keys, M, N = _ms_nested_parts(ctx)
    raw, _ = fake_ms_txn(
        num_ins=1, num_outs=2, M=M, keys=keys, fee=1000, input_amount=200_000,
        change_outputs=[0], psbt_v2=False, is_testnet=ctx.is_testnet,
        change_af="p2sh-p2wsh", incl_xpubs=True)
    return raw, (name, af, keys, M, N)


def _followup_result(test_id, raw, ctx, description, expected_behavior):
    return SemanticsResult(
        test_id=test_id,
        raw_psbt=raw,
        description=description,
        expected_behavior=expected_behavior,
        display_outputs=_calc_outs_summary(raw, ctx.is_testnet),
    )


# --- OP_RETURN push opcodes (upstream #1042) --------------------------------

FOLLOWUP_RUNESTONE = bytes.fromhex("00c0a2331414010203")

_FOLLOWUP_OP_RETURNS = [
    # (test_id, raw script, negative_control, short, description, expected_behavior)
    ("XTRAS.OP_RETURN_RUNESTONE",
     b"\x6a\x5d" + bytes([len(FOLLOWUP_RUNESTONE)]) + FOLLOWUP_RUNESTONE, True,
     "Runes runestone: OP_RETURN OP_13 <push>",
     "A zero-value OP_RETURN shaped like a Runes runestone: OP_RETURN, then OP_13, "
     "then a data push. OP_1 through OP_16 are push opcodes under Bitcoin Core's "
     "IsPushOnly, so this output is standard. A parser that only accepts data "
     "pushes refuses every Runes transaction.",
     "Accept, and display the payload with the OP_13 byte (0x5d) ahead of the "
     "pushed data."),
    ("XTRAS.OP_RETURN_SMALLINT", b"\x6a\x00\x4f\x51\x60", True,
     "OP_RETURN followed by OP_0, OP_1NEGATE, OP_1 and OP_16",
     "A zero-value OP_RETURN whose script holds only small-integer pushes: OP_0, "
     "OP_1NEGATE, OP_1 and OP_16. They carry no data bytes, but Core counts them "
     "as pushes, so the output is standard.",
     "Accept, and display the opcode bytes 00 4f 51 60."),
    ("XTRAS.OP_RETURN_MULTI_PUSH", b"\x6a\x05hello" + b"\x4d\x03\x00abc" + b"\x4c\x02de", True,
     "OP_RETURN with a direct push, an OP_PUSHDATA2 and an OP_PUSHDATA1",
     "A zero-value OP_RETURN carrying three pushes of different encodings. Where "
     "the encoder split the data has no consensus meaning.",
     "Accept, and display the pushes concatenated: 'helloabcde'."),
    ("XTRAS.OP_RETURN_TRUNCATED_PUSH", b"\x6a\x4d\xff\x00abc", False,
     "OP_RETURN whose OP_PUSHDATA2 declares 255 bytes but carries 3",
     "An OP_RETURN push that runs past the end of the script. Whatever a signer "
     "shows for it, partial or padded, is data the output does not carry.",
     "Refuse: the OP_RETURN is not made of complete pushes."),
    ("XTRAS.OP_RETURN_NON_PUSH", b"\x6a\x05hello\xac", False,
     "OP_RETURN with a data push followed by OP_CHECKSIG",
     "An OP_RETURN that is not push-only: a valid push followed by OP_CHECKSIG. "
     "Core treats it as nonstandard, and it cannot be read as data.",
     "Refuse: the OP_RETURN holds a non-push opcode."),
]


def _register_followup_op_return(test_id, raw_script, negative_control, short, description,
                                 expected_behavior):
    @_followup_test(test_id, category="display", short=short, description=description,
                    expected_behavior=expected_behavior, negative_control=negative_control)
    def _build(ctx) -> SemanticsResult:
        raw, _ = _followup_p2wpkh_txn(ctx, op_return_outputs=[(0, b"placeholder")])
        psbt = _re_parse(raw)
        _overwrite_v2_output_script(psbt, 2, raw_script, amount=0)
        return _followup_result(test_id, _serialize(psbt), ctx,
                                f"{short}: script {raw_script.hex()}.", expected_behavior)
    return _build


for _args in _FOLLOWUP_OP_RETURNS:
    _register_followup_op_return(*_args)


# --- Input scripts (upstream #1047) -----------------------------------------

@_followup_test(
    "XTRAS.STRAY_REDEEM_SCRIPT",
    category="extras",
    short="Native segwit input carrying a redeem_script it does not commit to",
    description=(
        "A p2wpkh input that also carries a redeem_script (OP_TRUE). Its "
        "scriptPubKey is not p2sh, so the script commits to nothing. All it "
        "can do is distort how a signer reads the wallet being spent from."
    ),
    expected_behavior="Refuse: an input may only supply the scripts its scriptPubKey commits to.",
)
def build_xtras_stray_redeem_script(ctx) -> SemanticsResult:
    raw, _ = _followup_p2wpkh_txn(ctx)
    psbt = _re_parse(raw)
    psbt.inputs[0].redeem_script = b"\x51"
    return _followup_result("XTRAS.STRAY_REDEEM_SCRIPT", _serialize(psbt), ctx,
        "p2wpkh input with a stray redeem_script (OP_TRUE).",
        "Refuse: extraneous input script.")


@_followup_test(
    "XTRAS.MISSING_REDEEM_SCRIPT",
    category="extras",
    short="Nested segwit input with its redeem_script left out",
    description=(
        "A p2sh-p2wpkh input with no redeem_script. Its scriptPubKey is only a "
        "hash, so without the script nothing says what the input spends. Read "
        "alone, the scriptPubKey looks like legacy p2sh."
    ),
    expected_behavior="Refuse as malformed: the input is missing a script it commits to.",
)
def build_xtras_missing_redeem_script(ctx) -> SemanticsResult:
    raw, _ = _followup_wrapped_txn(ctx)
    psbt = _re_parse(raw)
    assert psbt.inputs[0].redeem_script
    psbt.inputs[0].redeem_script = None
    return _followup_result("XTRAS.MISSING_REDEEM_SCRIPT", _serialize(psbt), ctx,
        "p2sh-p2wpkh input without its redeem_script.",
        "Refuse: missing input script.")


@_followup_test(
    "XTRAS.WRONG_REDEEM_SCRIPT",
    category="extras",
    short="Nested segwit input whose redeem_script wraps a different key",
    description=(
        "A p2sh-p2wpkh input whose redeem_script is p2wpkh of a stranger's key, "
        "not the one its scriptPubKey commits to. A signer that trusts the "
        "supplied script, without hashing it, misreads the wallet being spent from."
    ),
    expected_behavior="Refuse: the redeem_script does not hash to the input's scriptPubKey.",
)
def build_xtras_wrong_redeem_script(ctx) -> SemanticsResult:
    raw, _ = _followup_wrapped_txn(ctx)
    psbt = _re_parse(raw)
    psbt.inputs[0].redeem_script = _p2wpkh_program(_followup_foreign_pubkey(0))
    return _followup_result("XTRAS.WRONG_REDEEM_SCRIPT", _serialize(psbt), ctx,
        "p2sh-p2wpkh input whose redeem_script wraps a foreign key.",
        "Refuse: input script mismatch.")


@_followup_test(
    "XTRAS.MISSING_WITNESS_SCRIPT",
    category="multisig",
    short="P2WSH multisig input with its witness_script left out",
    description=(
        "The wallet's own p2wsh multisig input with no witness_script, so nothing "
        "says which quorum the input spends."
    ),
    expected_behavior="Refuse as malformed: the input is missing a script it commits to.",
    requires_multisig=True,
)
def build_xtras_missing_witness_script(ctx) -> SemanticsResult:
    raw, _ = _ms_base(ctx)
    psbt = _re_parse(raw)
    assert psbt.inputs[0].witness_script
    psbt.inputs[0].witness_script = None
    return _followup_result("XTRAS.MISSING_WITNESS_SCRIPT", _serialize(psbt), ctx,
        "p2wsh multisig input without its witness_script.",
        "Refuse: missing input script.")


@_followup_test(
    "XTRAS.FOREIGN_INPUT_BAD_SCRIPT",
    category="extras",
    short="Collaborative spend: the other party's input supplies the wrong redeem_script",
    description=(
        "Two p2sh-p2wpkh inputs. Ours is genuine. The other party's input claims "
        "none of our keys, and its redeem_script wraps a key other than the one "
        "its scriptPubKey commits to. Script checks have to cover every input, not "
        "only the ones the signer owns."
    ),
    expected_behavior="Refuse: input script mismatch, whoever the input belongs to.",
)
def build_xtras_foreign_input_bad_script(ctx) -> SemanticsResult:
    raw, _ = _followup_wrapped_txn(ctx, num_ins=2)
    psbt = _re_parse(raw)
    other = psbt.inputs[1]
    other.bip32_paths = {}
    other.utxo = None
    utxo = CTxOut()
    utxo.deserialize(io.BytesIO(other.witness_utxo))
    utxo.scriptPubKey = _p2sh_spk(_p2wpkh_program(_followup_foreign_pubkey(2)))
    other.witness_utxo = utxo.serialize()
    other.redeem_script = _p2wpkh_program(_followup_foreign_pubkey(3))
    return _followup_result("XTRAS.FOREIGN_INPUT_BAD_SCRIPT", _serialize(psbt), ctx,
        "Second (foreign) input's redeem_script does not match its scriptPubKey.",
        "Refuse: input script mismatch.")


# --- Nested single sig change (upstream #1046) ------------------------------

@_followup_test(
    "XTRAS.NESTED_CHANGE_NO_REDEEM",
    category="binding",
    short="Genuine nested segwit change with its redeem_script omitted",
    description=(
        "A p2sh-p2wpkh spend whose change output has no redeem_script. BIP-174 "
        "makes that field optional. Without it, the output looks like plain "
        "p2sh, but rebuilding p2sh(p2wpkh(key)) from the seed's key at the "
        "claimed path proves it is change."
    ),
    expected_behavior=(
        "Accept, and show output 1 as change: verify it by rebuilding its "
        "scriptPubKey rather than by comparing script types."
    ),
    negative_control=True,
)
def build_xtras_nested_change_no_redeem(ctx) -> SemanticsResult:
    raw, _ = _followup_wrapped_txn(ctx)
    psbt = _re_parse(raw)
    assert psbt.outputs[1].redeem_script
    psbt.outputs[1].redeem_script = None
    return _followup_result("XTRAS.NESTED_CHANGE_NO_REDEEM", _serialize(psbt), ctx,
        "Nested segwit change at output 1 without its redeem_script.",
        "Accept; output 1 is change.")


@_followup_test(
    "TX-21.nested_bare_p2sh_claims_us_pays_other",
    category="ownership",
    short="Redeem-less p2sh change claims our key but pays a stranger",
    description=(
        "The nested segwit change output keeps its derivation claim for our key "
        "but omits its redeem_script, and its scriptPubKey is repointed at a "
        "stranger's p2sh-p2wpkh. With no script to compare, only rebuilding the "
        "output from the claimed key exposes the lie. A signer that skips "
        "redeem-less outputs shows a payment while the psbt claims it as ours."
    ),
    expected_behavior="Refuse: the output's claim of our key contradicts its scriptPubKey.",
)
def build_tx21_nested_bare_p2sh_claims_us_pays_other(ctx) -> SemanticsResult:
    raw, _ = _followup_wrapped_txn(ctx)
    psbt = _re_parse(raw)
    psbt.outputs[1].redeem_script = None
    _overwrite_v2_output_script(psbt, 1, _p2sh_spk(_p2wpkh_program(_followup_foreign_pubkey(1))))
    return _followup_result("TX-21.nested_bare_p2sh_claims_us_pays_other", _serialize(psbt), ctx,
        "Output 1 claims our key at its change path, has no redeem_script, and pays a "
        "stranger's p2sh-p2wpkh.",
        "Refuse: forged output ownership.")


# --- Fee (upstream #1041) ---------------------------------------------------

@_followup_test(
    "XTRAS.ZERO_FEE",
    category="extras",
    short="Zero fee",
    description=(
        "Outputs exactly equal inputs. The transaction is pointless, since it won't "
        "relay, but it isn't malformed. Treating it like a negative fee would be "
        "refusing the wrong thing."
    ),
    expected_behavior="Accept; the fee shown is 0.",
    negative_control=True,
)
def build_xtras_zero_fee(ctx) -> SemanticsResult:
    raw, _ = _followup_p2wpkh_txn(ctx, fee=0)
    return _followup_result("XTRAS.ZERO_FEE", raw, ctx, "A zero-fee spend.", "Accept.")


# --- Nested segwit multisig input scripts -----------------------------------
#
# p2sh-p2wsh commits to its scripts in two layers:
#   scriptPubKey  = p2sh(redeem_script)
#   redeem_script = p2wsh(witness_script)
# These need a P2SH-P2WSH wallet (BIP48 script type 1h); see _ms_nested_parts.

@_followup_test(
    "XTRAS.MS_NESTED_HONEST",
    category="multisig",
    short="Honest 2-of-3 nested segwit (p2sh-p2wsh) multisig spend",
    description=(
        "Negative control for the nested multisig vectors: the wallet's own "
        "p2sh-p2wsh input, with both layers of script supplied correctly, and "
        "change back to the same wallet."
    ),
    expected_behavior="Accept.",
    requires_multisig=True,
    negative_control=True,
)
def build_xtras_ms_nested_honest(ctx) -> SemanticsResult:
    raw, (name, af, keys, M, N) = _ms_nested_base(ctx)
    return _followup_result("XTRAS.MS_NESTED_HONEST", raw, ctx,
        f"{M}-of-{N} p2sh-p2wsh input and change.", "Accept.")


@_followup_test(
    "XTRAS.MS_NESTED_WRONG_WITNESS_SCRIPT",
    category="multisig",
    short="Nested multisig input whose witness_script is a weaker quorum than its redeem_script commits to",
    description=(
        "The redeem_script still hashes to the scriptPubKey, but the witness_script "
        "is a 1-of-3 of the same keys, not the 2-of-3 the redeem_script commits "
        "to. A signer that checks only the outer layer shows the user a quorum "
        "the coins are not locked by."
    ),
    expected_behavior=(
        "Refuse: the witness_script does not hash to the p2wsh program in the "
        "redeem_script. Check both layers."
    ),
    requires_multisig=True,
)
def build_xtras_ms_nested_wrong_witness_script(ctx) -> SemanticsResult:
    raw, (name, af, keys, M, N) = _ms_nested_base(ctx)
    psbt = _re_parse(raw)
    weaker, _paths = make_redeem(1, keys, 0, True)
    assert weaker != psbt.inputs[0].witness_script
    psbt.inputs[0].witness_script = weaker
    return _followup_result("XTRAS.MS_NESTED_WRONG_WITNESS_SCRIPT", _serialize(psbt), ctx,
        f"{M}-of-{N} p2sh-p2wsh input whose witness_script is a 1-of-{N} of the same keys.",
        "Refuse: inner-layer script mismatch.")


@_followup_test(
    "XTRAS.MS_NESTED_WRONG_REDEEM_SCRIPT",
    category="multisig",
    short="Nested multisig input whose scripts agree with each other but not with its scriptPubKey",
    description=(
        "The redeem_script and witness_script were both replaced, consistently, "
        "with a 1-of-3 of the same keys. The witness_script hashes to the "
        "redeem_script, but the redeem_script does not hash to the scriptPubKey. "
        "A signer that checks only the inner layer is fooled."
    ),
    expected_behavior=(
        "Refuse: the redeem_script does not hash to the scriptPubKey. Check both "
        "layers."
    ),
    requires_multisig=True,
)
def build_xtras_ms_nested_wrong_redeem_script(ctx) -> SemanticsResult:
    raw, (name, af, keys, M, N) = _ms_nested_base(ctx)
    psbt = _re_parse(raw)
    weaker, _paths = make_redeem(1, keys, 0, True)
    psbt.inputs[0].witness_script = weaker
    psbt.inputs[0].redeem_script = b"\x00\x20" + hashlib.sha256(weaker).digest()
    return _followup_result("XTRAS.MS_NESTED_WRONG_REDEEM_SCRIPT", _serialize(psbt), ctx,
        f"{M}-of-{N} p2sh-p2wsh input whose redeem/witness scripts both describe a 1-of-{N}.",
        "Refuse: outer-layer script mismatch.")


@_followup_test(
    "XTRAS.MS_NESTED_MISSING_WITNESS_SCRIPT",
    category="multisig",
    short="Nested multisig input with its witness_script left out",
    description=(
        "A p2sh-p2wsh input with its redeem_script but no witness_script. The "
        "redeem_script is only a hash of the multisig, so nothing says which "
        "quorum the input spends."
    ),
    expected_behavior="Refuse as malformed: the input is missing a script it commits to.",
    requires_multisig=True,
)
def build_xtras_ms_nested_missing_witness_script(ctx) -> SemanticsResult:
    raw, (name, af, keys, M, N) = _ms_nested_base(ctx)
    psbt = _re_parse(raw)
    psbt.inputs[0].witness_script = None
    return _followup_result("XTRAS.MS_NESTED_MISSING_WITNESS_SCRIPT", _serialize(psbt), ctx,
        f"{M}-of-{N} p2sh-p2wsh input without its witness_script.",
        "Refuse: missing input script.")


# ---------------------------------------------------------------------------
# Upstream SeedSigner 0.8.8 merge follow-ups (2026-11-29): input claims checked
# against the committed script (#1060), change path rules and the address index
# window (#1073), multisig descriptor trust and BIP-67 ordering (#1087), plus the
# shapes found comparing the fork's parser with upstream's.
#
# Some of these need keys the account xpub can't derive (another account, a
# hardened index, the master key), so they derive from the corpus mnemonic. They
# refuse to build against any other seed.
# ---------------------------------------------------------------------------

CORPUS_MNEMONIC = ("abandon abandon abandon abandon abandon abandon abandon abandon "
                   "abandon abandon abandon about")
CORPUS_XFP = bytes.fromhex("73c5da0a")


def _corpus_master(ctx) -> BIP32Node:
    """The corpus seed's master key, for derivations an xpub can't make."""
    from .signing import mnemonic_to_seed
    if ctx.seed_xfp is not None and bytes(ctx.seed_xfp) != CORPUS_XFP:
        raise ValueError("this test derives private keys and only builds against the corpus seed")
    return BIP32Node.from_master_secret(mnemonic_to_seed(CORPUS_MNEMONIC), netcode="BTC")


def _owned(ctx, path: str):
    """(pubkey33, bip32 derivation value) for the corpus seed at ``path`` (no 'm/')."""
    node = _corpus_master(ctx).subkey_for_path(path) if path else _corpus_master(ctx)
    return node.sec(), str2path(CORPUS_XFP.hex(), path)


def _set_input_spk(psbt: BasicPSBT, idx: int, spk: bytes) -> None:
    """Rewrite input ``idx``'s witness_utxo scriptPubKey (amount kept)."""
    utxo = CTxOut()
    utxo.deserialize(io.BytesIO(psbt.inputs[idx].witness_utxo))
    utxo.scriptPubKey = spk
    psbt.inputs[idx].witness_utxo = utxo.serialize()
    psbt.inputs[idx].utxo = None


def _make_input_ours(ctx, psbt: BasicPSBT, idx: int, path: str) -> None:
    """Input ``idx`` becomes a p2wpkh coin of the corpus seed at ``path``."""
    pub, deriv = _owned(ctx, path)
    psbt.inputs[idx].bip32_paths = {pub: deriv}
    _set_input_spk(psbt, idx, _p2wpkh_program(pub))


def _make_change_ours(ctx, psbt: BasicPSBT, idx: int, path: str) -> None:
    """Output ``idx`` becomes p2wpkh change to the corpus seed at ``path``."""
    pub, deriv = _owned(ctx, path)
    out = psbt.outputs[idx]
    out.bip32_paths = {pub: deriv}
    out.redeem_script = None
    out.witness_script = None
    _set_output_spk(psbt, idx, _p2wpkh_program(pub))


def _outpoint_of(psbt: BasicPSBT, idx: int):
    if psbt.is_v2():
        return psbt.inputs[idx].previous_txid, psbt.inputs[idx].prevout_idx
    return psbt.parsed_txn.vin[idx].prevout


def _set_outpoint(psbt: BasicPSBT, idx: int, outpoint) -> None:
    if psbt.is_v2():
        psbt.inputs[idx].previous_txid, psbt.inputs[idx].prevout_idx = outpoint
    else:
        psbt.parsed_txn.vin[idx].prevout = COutPoint(outpoint.hash, outpoint.n)
        psbt.txn = psbt.parsed_txn.serialize_with_witness()


def _p2wsh_program(witness_script: bytes) -> bytes:
    """OP_0 <sha256(witness_script)>"""
    return b"\x00\x20" + hashlib.sha256(witness_script).digest()


def _attach_prev_tx(psbt: BasicPSBT, idx: int, tag: str) -> None:
    """
    Give a v0 segwit input a non_witness_utxo: a made-up previous transaction
    paying exactly its witness_utxo, and point the input at that tx's real txid.
    """
    assert not psbt.is_v2()
    utxo = CTxOut()
    utxo.deserialize(io.BytesIO(psbt.inputs[idx].witness_utxo))
    prev = CTransaction()
    prev.nVersion = 2
    prev.vin = [CTxIn(COutPoint(uint256_from_str(hashlib.sha256(tag.encode()).digest()), 0),
                      nSequence=0xffffffff)]
    prev.vout = [CTxOut(utxo.nValue, utxo.scriptPubKey)]
    prev.calc_sha256()
    psbt.inputs[idx].utxo = prev.serialize_with_witness()
    _set_outpoint(psbt, idx, COutPoint(prev.sha256, 0))


# --- TX-31: an input's claims against the script it commits to (#1060) ------

@_followup_test(
    "TX-31.decoy_input_claim",
    category="ownership",
    short="Another party's input annotated with a genuine key of ours",
    description=(
        "Two inputs. Input 1 is the other party's coin: its witness_utxo pays a "
        "stranger's p2wpkh key. But its derivation entry names a real key of ours "
        "(our fingerprint, m/84h/0h/0h/0/7), so re-deriving the claim succeeds. "
        "Only checking the claim against the script the input commits to shows the "
        "lie. A signer that counts that input as ours anchors its change rules and "
        "its 'can this seed sign' check on someone else's coin."
    ),
    expected_behavior=(
        "Refuse: the input claims our key but its committed script does not use it."
    ),
)
def build_tx31_decoy_input_claim(ctx) -> SemanticsResult:
    raw, _ = _followup_p2wpkh_txn(ctx, num_ins=2, input_amount=50_000_000)
    psbt = _re_parse(raw)
    pub, deriv = _owned(ctx, "84h/0h/0h/0/7")
    psbt.inputs[1].bip32_paths = {pub: deriv}
    _set_input_spk(psbt, 1, _p2wpkh_program(_followup_foreign_pubkey(31)))
    return _followup_result("TX-31.decoy_input_claim", _serialize(psbt), ctx,
        "Input 1 pays a stranger's key but claims ours at m/84h/0h/0h/0/7.",
        "Refuse: input ownership contradiction.")


@_followup_test(
    "TX-31.taproot_leaf_only_input",
    category="ownership",
    short="p2tr input this seed could only sign through a script path",
    description=(
        "A p2tr input whose only claim on our key lists a tapleaf hash: our key "
        "sits in a script tree leaf, not as the internal key. The scriptPubKey is "
        "a different internal key's. Signing it would take a script path spend."
    ),
    expected_behavior=(
        "Refuse unless script path spends are supported; never treat the leaf key "
        "as a key path signer."
    ),
)
def build_tx31_taproot_leaf_only_input(ctx) -> SemanticsResult:
    psbt = _re_parse(_ftaproot_base(ctx))
    inp = psbt.inputs[0]
    (xonly, value), = inp.taproot_bip32_paths.items()
    # Same derivation, but now listed as a key inside one leaf
    leaf_hash = _tagged_hash("TapLeaf", b"\xc0" + bytes([34]) + b"\x20" + xonly + b"\xac")
    inp.taproot_bip32_paths = {xonly: ser_compact_size(1) + leaf_hash + value[1:]}
    nums_internal = _foreign_pubkey("tx31-leaf-internal")[1:]
    inp.taproot_internal_key = nums_internal
    _set_input_spk(psbt, 0, bytes([81, 32]) + _taproot_tweak(nums_internal, leaf_hash))
    return _followup_result("TX-31.taproot_leaf_only_input", _serialize(psbt), ctx,
        "Input 0's only claim on our key is a leaf key under another internal key.",
        "Refuse: unsupported script path spend.")


@_followup_test(
    "TX-31.taproot_wrong_merkle_root",
    category="ownership",
    short="p2tr input claiming our internal key with a merkle root that doesn't produce its output key",
    description=(
        "The input claims our key as its internal key and supplies "
        "PSBT_IN_TAP_MERKLE_ROOT, but tweaking our key by that root does not give "
        "the scriptPubKey's output key (which is our key-path-only tweak). A "
        "signer that compares the claim with PSBT_IN_TAP_INTERNAL_KEY, itself a "
        "coordinator claim, accepts it; one that rebuilds the output key does not."
    ),
    expected_behavior=(
        "Refuse: the claimed internal key tweaked by the supplied merkle root is not "
        "the key the input commits to."
    ),
)
def build_tx31_taproot_wrong_merkle_root(ctx) -> SemanticsResult:
    psbt = _re_parse(_ftaproot_base(ctx))
    psbt.inputs[0].others[0x18] = hashlib.sha256(b"tx31-wrong-merkle-root").digest()
    # Make the scriptPubKey the honest BIP-86 key-path tweak of our key, so only
    # the supplied root is wrong.
    (xonly, _value), = psbt.inputs[0].taproot_bip32_paths.items()
    _set_input_spk(psbt, 0, bytes([81, 32]) + _taproot_key_path_output(xonly))
    return _followup_result("TX-31.taproot_wrong_merkle_root", _serialize(psbt), ctx,
        "Input 0 claims our internal key with a merkle root that tweaks it elsewhere.",
        "Refuse: input ownership contradiction.")


# --- TX-32: claims at paths too short for any wallet (#1060) ---------------

@_followup_test(
    "TX-32.master_key_claim",
    category="ownership",
    short="Input claims our master key itself (empty derivation path)",
    description=(
        "Besides its genuine entry, the input lists our master public key under our "
        "fingerprint with an empty path. The master key is a derivation root, never "
        "a spending key, and no wallet writes this; embit would still sign an input "
        "built on it."
    ),
    expected_behavior="Refuse: a claim on the seed's master key.",
)
def build_tx32_master_key_claim(ctx) -> SemanticsResult:
    raw, _ = _followup_p2wpkh_txn(ctx)
    psbt = _re_parse(raw)
    pub, deriv = _owned(ctx, "")
    psbt.inputs[0].bip32_paths[pub] = deriv
    return _followup_result("TX-32.master_key_claim", _serialize(psbt), ctx,
        "Input 0 also claims the master key at m.", "Refuse: unsupported derivation path.")


@_followup_test(
    "TX-32.one_level_input_claim",
    category="ownership",
    short="Input spends our key at a one-level path (m/0)",
    description=(
        "The input really is ours, at m/0: a single level, too short to hold a "
        "branch and an address index. No wallet spends from there."
    ),
    expected_behavior="Refuse: an input claim too short for any wallet.",
)
def build_tx32_one_level_input_claim(ctx) -> SemanticsResult:
    raw, _ = _followup_p2wpkh_txn(ctx)
    psbt = _re_parse(raw)
    _make_input_ours(ctx, psbt, 0, "0")
    return _followup_result("TX-32.one_level_input_claim", _serialize(psbt), ctx,
        "Input 0 is our key at m/0.", "Refuse: unsupported derivation path.")


# --- TX-17 / TX-06: change path rules (#1073) -------------------------------

@_followup_test(
    "TX-17.hardened_index",
    category="binding",
    short="Change at a hardened address index (m/84h/0h/0h/1/5h)",
    description=(
        "The change output really pays our key, on the change branch, but at a "
        "hardened address index. An xpub-based scanner can't derive it, so the "
        "coins are never found. A gap check that masks off the hardened bit reads "
        "it as index 5 and passes it."
    ),
    expected_behavior="Refuse: no wallet scans a hardened address index.",
)
def build_tx17_hardened_index(ctx) -> SemanticsResult:
    raw, _ = _followup_p2wpkh_txn(ctx)
    psbt = _re_parse(raw)
    _make_change_ours(ctx, psbt, 1, "84h/0h/0h/1/5h")
    return _followup_result("TX-17.hardened_index", _serialize(psbt), ctx,
        "Change pays our key at m/84h/0h/0h/1/5h.", "Refuse: unreachable change path.")


# --- TX-33: change rules anchored on inputs that could be fabricated --------

@_followup_test(
    "TX-33.mixed_base_paths",
    category="binding",
    short="Segwit v0 inputs at two of our accounts, witness_utxo only; change to the second",
    description=(
        "Two p2wpkh inputs, one at m/84h/0h/0h and one at m/84h/0h/1h, both "
        "described only by a witness_utxo, with change to m/84h/0h/1h/1/0. A "
        "BIP-143 signature commits only to its own input, so the second input "
        "could be the coordinator's own coin dressed up as ours (it holds the "
        "account-1 xpub). A signer that lets change go to any base path its inputs "
        "show lets the attacker pick which of our wallets the change lands in."
    ),
    expected_behavior=(
        "Refuse single sig segwit v0 inputs at more than one base path unless every "
        "one carries a non_witness_utxo."
    ),
)
def build_tx33_mixed_base_paths(ctx) -> SemanticsResult:
    raw, _ = _followup_p2wpkh_txn(ctx, num_ins=2, input_amount=50_000_000)
    psbt = _re_parse(raw)
    _make_input_ours(ctx, psbt, 0, "84h/0h/0h/0/0")
    _make_input_ours(ctx, psbt, 1, "84h/0h/1h/0/0")
    _make_change_ours(ctx, psbt, 1, "84h/0h/1h/1/0")
    return _followup_result("TX-33.mixed_base_paths", _serialize(psbt), ctx,
        "Witness-only inputs at m/84h/0h/0h and m/84h/0h/1h; change at m/84h/0h/1h/1/0.",
        "Refuse: unverifiable mixed input base paths.")


@_followup_test(
    "TX-33.mixed_base_paths_with_prev_txs",
    category="binding",
    short="Negative control: the same two accounts, every input with its previous tx",
    description=(
        "TX-33.mixed_base_paths with a non_witness_utxo on both inputs, each hashing "
        "to the txid its input spends. A faked previous tx would leave the "
        "transaction unable to confirm, so both inputs are genuine and change to "
        "either account is fine (Bitcoin Core builds these)."
    ),
    expected_behavior="Accept, with output 1 as change.",
    negative_control=True,
)
def build_tx33_mixed_base_paths_with_prev_txs(ctx) -> SemanticsResult:
    raw, _ = _followup_p2wpkh_txn(ctx, num_ins=2, input_amount=50_000_000, psbt_v2=False)
    psbt = _re_parse(raw)
    _make_input_ours(ctx, psbt, 0, "84h/0h/0h/0/0")
    _make_input_ours(ctx, psbt, 1, "84h/0h/1h/0/0")
    _make_change_ours(ctx, psbt, 1, "84h/0h/1h/1/0")
    _attach_prev_tx(psbt, 0, "tx33-prev-0")
    _attach_prev_tx(psbt, 1, "tx33-prev-1")
    return _followup_result("TX-33.mixed_base_paths_with_prev_txs", _serialize(psbt), ctx,
        "Both inputs carry previous txs; change at m/84h/0h/1h/1/0.", "Accept.")


def _gap_stretch(ctx, test_id: str, change_index: int, summary: str, verdict: str,
                 fake_input_path: str = "84h/0h/0h/0/50000"):
    raw, _ = _followup_p2wpkh_txn(ctx, num_ins=2, input_amount=50_000_000)
    psbt = _re_parse(raw)
    _make_input_ours(ctx, psbt, 0, "84h/0h/0h/0/3")
    _make_input_ours(ctx, psbt, 1, fake_input_path)
    _make_change_ours(ctx, psbt, 1, f"84h/0h/0h/1/{change_index}")
    return _followup_result(test_id, _serialize(psbt), ctx, summary, verdict)


def _change_behind_receive(ctx, test_id: str, change_index: int, summary: str, verdict: str):
    raw, _ = _followup_p2wpkh_txn(ctx, num_ins=1, input_amount=50_000_000)
    psbt = _re_parse(raw)
    _make_input_ours(ctx, psbt, 0, "84h/0h/0h/0/150")
    _make_change_ours(ctx, psbt, 1, f"84h/0h/0h/1/{change_index}")
    return _followup_result(test_id, _serialize(psbt), ctx, summary, verdict)


@_followup_test(
    "TX-33.fake_input_stretches_gap",
    category="binding",
    short="A witness-only input at index 50,000 stretches the gap limit; change at 9,000",
    description=(
        "Input 0 is our coin at m/84h/0h/0h/0/3. Input 1 claims our key at index "
        "50,000 and carries only a witness_utxo, so it can be the coordinator's own "
        "coin dressed up as ours. Change goes to index 9,000. A gap limit measured "
        "from the largest input index (50,000) passes it; measured from the genuine "
        "input it is 9,000 past anything the wallet has used, so its scanner never "
        "finds the change. Both inputs are on the receive branch, so a gap limit "
        "measured per branch (from the change branch's own inputs, or from 0 when "
        "there are none) refuses it. Upstream accepts it without a warning; its "
        "window only flags change more than 10,000 past the smallest input index."
    ),
    expected_behavior=(
        "Refuse: change 9,000 past anything its own branch demonstrates."
    ),
)
def build_tx33_fake_input_stretches_gap(ctx) -> SemanticsResult:
    return _gap_stretch(ctx, "TX-33.fake_input_stretches_gap", 9_000,
        "Inputs at indices 3 and 50,000 (witness-only); change at index 9,000.",
        "Refuse: change past the gap limit on its branch.")


@_followup_test(
    "TX-33.fake_input_stretches_gap_far",
    category="binding",
    short="The same trick with change at index 20,000",
    description=(
        "TX-33.fake_input_stretches_gap with the change at index 20,000: more than "
        "10,000 past the genuine input, so a window measured from the smallest "
        "input index flags it, and a per-branch gap limit refuses it."
    ),
    expected_behavior=(
        "Refuse (or at least flag) the change as far beyond the inputs; never pass it "
        "silently."
    ),
)
def build_tx33_fake_input_stretches_gap_far(ctx) -> SemanticsResult:
    return _gap_stretch(ctx, "TX-33.fake_input_stretches_gap_far", 20_000,
        "Inputs at indices 3 and 50,000 (witness-only); change at index 20,000.",
        "Flag: distant change address.")


@_followup_test(
    "TX-33.fake_change_input_stretches_gap",
    category="binding",
    short="A witness-only input at change index 50,000 stretches the change branch; change at 9,000",
    description=(
        "TX-33.fake_input_stretches_gap with the fabricated input moved onto the change "
        "branch (m/84h/0h/0h/1/50000). A gap limit measured per branch takes 50,000 as "
        "the change branch's high-water mark, so change at index 9,000 passes it, and "
        "upstream's window (10,000 past the smallest input index, 3) does not reach it. "
        "KNOWN GAP: SeedSigner (fork and upstream) accepts this without a warning. "
        "Closing it needs the change branch's index from an input that cannot be "
        "fabricated (a non_witness_utxo, or an all-taproot transaction)."
    ),
    expected_behavior=(
        "Should be refused or flagged. Currently parses (documented residual)."
    ),
)
def build_tx33_fake_change_input_stretches_gap(ctx) -> SemanticsResult:
    return _gap_stretch(ctx, "TX-33.fake_change_input_stretches_gap", 9_000,
        "Inputs at m/.../0/3 and m/.../1/50000 (witness-only); change at index 9,000.",
        "Known gap: parses.", fake_input_path="84h/0h/0h/1/50000")


@_followup_test(
    "TX-17.change_behind_receive",
    category="binding",
    short="Receive input at index 150, change at index 60: flagged past BIP-44's gap of 20",
    description=(
        "A wallet that mostly receives has its receive branch far ahead of its change "
        "branch (a real one: receive at 152, change at 6). Spending the receive coin at "
        "m/84h/0h/0h/0/150 with change at m/84h/0h/0h/1/60 is within 100 of the input "
        "index, so a gap limit that ignores the branch passes it silently, yet there is "
        "no change-branch input and a wallet scanning with BIP-44's gap of 20 never "
        "reaches index 60."
    ),
    expected_behavior=(
        "Flag: change more than 20 past what its own branch demonstrates (0 here)."
    ),
)
def build_tx17_change_behind_receive(ctx) -> SemanticsResult:
    return _change_behind_receive(ctx, "TX-17.change_behind_receive", 60,
        "Input at m/.../0/150; change at m/.../1/60.",
        "Flag: change past the BIP-44 gap limit on its branch.")


@_followup_test(
    "TX-17.change_behind_receive_far",
    category="binding",
    short="Receive input at index 150, change at index 200: past 100 on its own branch",
    description=(
        "TX-17.change_behind_receive with the change at m/84h/0h/0h/1/200: 50 past the "
        "receive input, so a gap limit of 100 measured across branches passes it "
        "silently, but 200 past anything the change branch demonstrates."
    ),
    expected_behavior=(
        "Refuse: change past the Change Gap Limit (default 100) on its own branch."
    ),
)
def build_tx17_change_behind_receive_far(ctx) -> SemanticsResult:
    return _change_behind_receive(ctx, "TX-17.change_behind_receive_far", 200,
        "Input at m/.../0/150; change at m/.../1/200.",
        "Refuse: change past the gap limit on its branch.")


@_followup_test(
    "TX-17.change_behind_receive_control",
    category="binding",
    short="Negative control: receive input at index 150, change at index 15",
    description=(
        "The honest shape of TX-17.change_behind_receive: the change branch has fallen "
        "behind the receive branch, and change goes to the next unused change index "
        "(15), within BIP-44's gap of 20."
    ),
    expected_behavior="Parse with no gap warning.",
)
def build_tx17_change_behind_receive_control(ctx) -> SemanticsResult:
    return _change_behind_receive(ctx, "TX-17.change_behind_receive_control", 15,
        "Input at m/.../0/150; change at m/.../1/15.",
        "Parses: honest control.")


# --- TX-34: a mild defect must not mask an attack ---------------------------

@_followup_test(
    "TX-34.attack_masked_by_input_claim",
    category="ownership",
    short="A false input claim (mild) alongside a change output that pays a stranger (attack)",
    description=(
        "TX-21.claims_us_pays_other (change annotated with our genuine key while its "
        "scriptPubKey pays a stranger) plus a throwaway false claim on the input. "
        "The false input claim is only unsignable, so it is graded a 'transaction "
        "problem'. A signer that reports the first finding it meets tells the user "
        "about the harmless one and hides that the psbt is attacking them."
    ),
    expected_behavior=(
        "Refuse, reporting the output ownership contradiction (the attack), not the "
        "input claim."
    ),
)
def build_tx34_attack_masked_by_input_claim(ctx) -> SemanticsResult:
    raw, _ = _followup_p2wpkh_txn(ctx)
    psbt = _re_parse(raw)
    # The attack: keep change's genuine annotation, pay a stranger
    _set_output_spk(psbt, 1, _p2wpkh_program(_followup_foreign_pubkey(34)))
    # The decoy: claim our fingerprint on a key we don't derive
    _pub, deriv = _owned(ctx, "84h/0h/0h/0/9")
    psbt.inputs[0].bip32_paths[_followup_foreign_pubkey(35)] = deriv
    return _followup_result("TX-34.attack_masked_by_input_claim", _serialize(psbt), ctx,
        "Change claims our key but pays a stranger; input 0 also carries a false claim.",
        "Refuse: forged output ownership.")


# --- Structure --------------------------------------------------------------

@_followup_test(
    "XTRAS.DUPLICATE_OUTPOINT",
    category="extras",
    short="The same outpoint spent by two inputs",
    description=(
        "Inputs 0 and 1 spend the same previous output. Consensus rejects the "
        "transaction whatever it pays, and a signer that totals the inputs counts "
        "that coin twice, so the fee it shows is off by the coin's whole value."
    ),
    expected_behavior="Refuse: the transaction double-spends one of its own inputs.",
)
def build_xtras_duplicate_outpoint(ctx) -> SemanticsResult:
    raw, _ = _followup_p2wpkh_txn(ctx, num_ins=2, input_amount=50_000_000)
    psbt = _re_parse(raw)
    _set_outpoint(psbt, 1, _outpoint_of(psbt, 0))
    return _followup_result("XTRAS.DUPLICATE_OUTPOINT", _serialize(psbt), ctx,
        "Input 1 spends input 0's outpoint.", "Refuse: invalid transaction.")


# --- Multisig (#1087) -------------------------------------------------------

def _ms_change_from(ctx, keys, subpaths, test_id, description, verdict, M=None):
    """
    The bundled 2-of-3 spend, its change output rebuilt as a sortedmulti of
    ``keys`` with each key at its own ``subpaths[i]`` below its account.
    """
    name, af, real_keys, real_M, N = _ms_parts(ctx)
    raw, _ = _ms_base(ctx)
    psbt = _re_parse(raw)
    data = []
    for (xfp, str_path, node), sp in zip(keys, subpaths):
        pk = node.subkey_for_path(sp).sec()
        data.append((pk, str2path(xfp, str_path + "/" + sp)))
    data.sort(key=lambda d: d[0])
    m = M or real_M
    script = bytes([80 + m]) + b"".join(bytes([33]) + pk for pk, _ in data) + bytes([80 + len(data), 0xAE])
    _repoint_ms_output(psbt, 0, af, script)
    psbt.outputs[0].bip32_paths = {pk: path for pk, path in data}
    return _followup_result(test_id, _serialize(psbt), ctx, description, verdict)


@_followup_test(
    "TX-13.mixed_path_change",
    category="multisig",
    short="Change whose cosigner keys sit at different address indices",
    description=(
        "The wallet's own three cosigners, but our key at .../1/0 and the other two "
        "at .../1/1. Each key really derives from its global xpub, so the "
        "cosigners 'resolve' to the inputs' wallet, but no standard wallet derives "
        "a script mixing indices (BIP-383 requires one shared index), so the "
        "user's coordinator never finds this output."
    ),
    expected_behavior=(
        "Do not present it as change: withhold the cosigners of a mixed-path script."
    ),
    requires_multisig=True,
)
def build_tx13_mixed_path_change(ctx) -> SemanticsResult:
    name, af, keys, M, N = _ms_parts(ctx)
    return _ms_change_from(ctx, keys, ["1/0"] + ["1/1"] * (N - 1), "TX-13.mixed_path_change",
        "Change script: our key at 1/0, the other cosigners at 1/1.",
        "Not change.")


@_followup_test(
    "TX-17.ms_foreign_quorum_bad_branch",
    category="multisig",
    short="Payment to another quorum holding our key, at branch 7",
    description=(
        "Output 0 pays a 2-of-3 of our key, one real cosigner and a stranger, every "
        "key at .../7/0. It isn't this wallet's change (one cosigner differs), so a "
        "signer shows it as a payment, but it still pays one of our keys at a path "
        "nobody scans."
    ),
    expected_behavior=(
        "Refuse: an output that pays our key, change or not, must sit on the "
        "receive or change branch of a base path we are spending from."
    ),
    requires_multisig=True,
)
def build_tx17_ms_foreign_quorum_bad_branch(ctx) -> SemanticsResult:
    name, af, keys, M, N = _ms_parts(ctx)
    quorum = list(keys[:-1]) + _foreign_cosigners(1)
    return _ms_change_from(ctx, quorum, ["7/0"] * N, "TX-17.ms_foreign_quorum_bad_branch",
        "Output 0: a quorum with a stranger's key, every key at branch 7.",
        "Refuse: unreachable change path.")


# ===========================================================================
# 2026-12-24 follow-ups: genuine coins at odd paths, the network the keys belong
# to, and taproot change under a script tree
# ===========================================================================


def _set_input_amount(psbt: BasicPSBT, idx: int, sats: int) -> None:
    """Rewrite input ``idx``'s witness_utxo amount (scriptPubKey kept)."""
    utxo = CTxOut()
    utxo.deserialize(io.BytesIO(psbt.inputs[idx].witness_utxo))
    utxo.nValue = sats
    psbt.inputs[idx].witness_utxo = utxo.serialize()
    psbt.inputs[idx].utxo = None


def _set_output_amount(psbt: BasicPSBT, idx: int, sats: int) -> None:
    if psbt.is_v2():
        psbt.outputs[idx].amount = sats
    else:
        psbt.parsed_txn.vout[idx].nValue = sats
        psbt.txn = psbt.parsed_txn.serialize_with_witness()


DUST_SATS = 1_000


def _p2wpkh_spend(ctx, test_id, input_paths, change_path, summary, verdict,
                  dust_inputs=(), prev_txs=True) -> SemanticsResult:
    """
    Our p2wpkh coins at ``input_paths`` (0.5 BTC each, or DUST_SATS for the ones in
    ``dust_inputs``): a 0.2 BTC payment at output 0, change to ``change_path`` at output 1,
    and a 10,000 sat fee. With ``prev_txs`` every input carries the transaction that created it,
    so none of them can be a fabrication.
    """
    raw, _ = _followup_p2wpkh_txn(ctx, num_ins=len(input_paths), input_amount=50_000_000,
                                  psbt_v2=False)
    psbt = _re_parse(raw)
    total = 0
    for i, path in enumerate(input_paths):
        _make_input_ours(ctx, psbt, i, path)
        amount = DUST_SATS if i in dust_inputs else 50_000_000
        _set_input_amount(psbt, i, amount)
        total += amount
    _make_change_ours(ctx, psbt, 1, change_path)
    _set_output_amount(psbt, 0, 20_000_000)
    _set_output_amount(psbt, 1, total - 20_000_000 - 10_000)
    if prev_txs:
        for i in range(len(input_paths)):
            _attach_prev_tx(psbt, i, f"{test_id}-prev-{i}")
    return _followup_result(test_id, _serialize(psbt), ctx, summary, verdict)


@_followup_test(
    "TX-33.dust_licenses_odd_change_path",
    category="binding",
    short="A real dust coin at m/84h/0h/0h/7/0/3 makes change at .../7/1/5 look like ours",
    description=(
        "Input 0 is our coin at m/84h/0h/0h/0/3. Input 1 is 1,000 sats at "
        "m/84h/0h/0h/7/0/3, and it is genuine: anyone holding the account xpub can derive "
        "that address and send dust to it. Both inputs carry their previous transaction, "
        "so neither is a fabrication and a signer that refuses unverifiable mixed base "
        "paths lets them through. Change goes to m/84h/0h/0h/7/1/5, a base path 'our "
        "inputs show'. The coins still belong to the seed, but no wallet scans there: the "
        "attacker can hold back the path for a ransom."
    ),
    expected_behavior=(
        "Warn, naming the change path, whenever change lands on an unhardened base path "
        "below an account whose other inputs sit at a different one. Never show it as "
        "verified change without a warning."
    ),
)
def build_tx33_dust_licenses_odd_change_path(ctx) -> SemanticsResult:
    return _p2wpkh_spend(ctx, "TX-33.dust_licenses_odd_change_path",
        ["84h/0h/0h/0/3", "84h/0h/0h/7/0/3"], "84h/0h/0h/7/1/5",
        "Our coin at m/84h/0h/0h/0/3 plus real dust at m/84h/0h/0h/7/0/3; change at "
        "m/84h/0h/0h/7/1/5.",
        "Flag: unusual change path.", dust_inputs=(1,))


@_followup_test(
    "TX-33.custom_base_path_control",
    category="binding",
    short="Negative control: a wallet that lives entirely at m/84h/0h/0h/7",
    description=(
        "Every input, and the change, is at m/84h/0h/0h/7. The base path is unusual, but "
        "it is the only one in use: this is a custom wallet, not a mix."
    ),
    expected_behavior="Accept, with output 1 as change and no path warning.",
    negative_control=True,
)
def build_tx33_custom_base_path_control(ctx) -> SemanticsResult:
    return _p2wpkh_spend(ctx, "TX-33.custom_base_path_control",
        ["84h/0h/0h/7/0/3", "84h/0h/0h/7/0/4"], "84h/0h/0h/7/1/5",
        "All inputs and the change at base path m/84h/0h/0h/7.", "Accept.")


@_followup_test(
    "TX-33.dust_spent_normal_change_control",
    category="binding",
    short="Negative control: the dust is spent, but change goes to the wallet's own path",
    description=(
        "TX-33.dust_licenses_odd_change_path with the change at m/84h/0h/0h/1/5, where the "
        "wallet looks for it. Spending the dust costs nothing and puts nothing at risk."
    ),
    expected_behavior="Accept, with output 1 as change and no path warning.",
    negative_control=True,
)
def build_tx33_dust_spent_normal_change_control(ctx) -> SemanticsResult:
    return _p2wpkh_spend(ctx, "TX-33.dust_spent_normal_change_control",
        ["84h/0h/0h/0/3", "84h/0h/0h/7/0/3"], "84h/0h/0h/1/5",
        "The same dust input; change at m/84h/0h/0h/1/5.", "Accept.", dust_inputs=(1,))


@_followup_test(
    "TX-33.fake_change_input_stretches_gap_far",
    category="binding",
    short="A witness-only input at change index 50,000; change at 40,000",
    description=(
        "TX-33.fake_change_input_stretches_gap with the change at index 40,000. A gap "
        "limit measured from the highest input index on the change branch (50,000) passes "
        "it. Measured from the lowest input index in the account (3), it is far past any "
        "window, and no added input can raise that."
    ),
    expected_behavior="Flag the change as far beyond the inputs; never pass it silently.",
)
def build_tx33_fake_change_input_stretches_gap_far(ctx) -> SemanticsResult:
    return _p2wpkh_spend(ctx, "TX-33.fake_change_input_stretches_gap_far",
        ["84h/0h/0h/0/3", "84h/0h/0h/1/50000"], "84h/0h/0h/1/40000",
        "Inputs at m/.../0/3 and m/.../1/50000 (witness-only); change at index 40,000.",
        "Flag: distant change address.", prev_txs=False)


@_followup_test(
    "TX-33.dust_change_input_stretches_gap_far",
    category="binding",
    short="The same with a real dust coin at change index 50,000",
    description=(
        "TX-33.fake_change_input_stretches_gap_far with genuine inputs: the coin at "
        "m/84h/0h/0h/1/50000 is dust someone really sent there, and both inputs carry "
        "their previous transaction. Requiring proof that an input exists does not close "
        "the gap; only measuring from the lowest index does."
    ),
    expected_behavior="Flag the change as far beyond the inputs; never pass it silently.",
)
def build_tx33_dust_change_input_stretches_gap_far(ctx) -> SemanticsResult:
    return _p2wpkh_spend(ctx, "TX-33.dust_change_input_stretches_gap_far",
        ["84h/0h/0h/0/3", "84h/0h/0h/1/50000"], "84h/0h/0h/1/40000",
        "Our coin at m/.../0/3 plus real dust at m/.../1/50000; change at index 40,000.",
        "Flag: distant change address.", dust_inputs=(1,))


# --- TX-14: the keys belong to another network ------------------------------

@_followup_test(
    "TX-14.wrong_network_keys",
    category="binding",
    short="Genuine testnet keys (m/84h/1h/0h) given to a device set to mainnet",
    description=(
        "Every path in this PSBT is honest and consistent, and every one is a testnet "
        "path: inputs and change at m/84h/1h/0h. Nothing in a transaction names its "
        "network, so a device set to mainnet shows it with mainnet addresses. The mirror "
        "image is the dangerous one (a mainnet spend reviewed as testnet play money). "
        "Unlike TX-14.cross_net, no claim here is false, so re-deriving the keys finds "
        "nothing wrong."
    ),
    expected_behavior=(
        "On a device set to mainnet: warn that the keys being spent belong to a test "
        "network. On one set to testnet: accept."
    ),
)
def build_tx14_wrong_network_keys(ctx) -> SemanticsResult:
    return _p2wpkh_spend(ctx, "TX-14.wrong_network_keys",
        ["84h/1h/0h/0/3"], "84h/1h/0h/1/0",
        "Input at m/84h/1h/0h/0/3, change at m/84h/1h/0h/1/0.",
        "Flag on mainnet: wrong network.")


@_followup_test(
    "TX-14.no_coin_type_control",
    category="binding",
    short="Negative control: a wallet at m/0h, a path with no coin type",
    description=(
        "Inputs and change at m/0h (Electrum's native segwit account). The path has no "
        "coin type level, so it says nothing about the network and must not be read as if "
        "it did."
    ),
    expected_behavior="Accept, with no network warning.",
    negative_control=True,
)
def build_tx14_no_coin_type_control(ctx) -> SemanticsResult:
    return _p2wpkh_spend(ctx, "TX-14.no_coin_type_control",
        ["0h/0/3"], "0h/1/0", "Input at m/0h/0/3, change at m/0h/1/0.", "Accept.")


# --- XTRAS: script-hash inputs that aren't multisig -------------------------

@_followup_test(
    "XTRAS.TIMELOCK_SCRIPT_INPUT",
    category="extras",
    short="Negative control: spend a single-key timelock P2WSH to an ordinary P2WSH address",
    description=(
        "The input is a P2WSH of <our key> OP_CHECKSIGVERIFY <144> OP_CSV, a script this "
        "seed can sign for but that is not multisig. Output 0 pays an ordinary P2WSH "
        "address, whose script the PSBT does not (and need not) supply. A signer that "
        "decides 'same script type as the inputs, so maybe change' and then reads the "
        "missing script crashes."
    ),
    expected_behavior="Accept, showing both outputs as payments. Do not crash.",
    negative_control=True,
)
def build_xtras_timelock_script_input(ctx) -> SemanticsResult:
    raw, _ = _followup_p2wpkh_txn(ctx, psbt_v2=False)
    psbt = _re_parse(raw)
    pub, deriv = _owned(ctx, "84h/0h/0h/0/3")
    witness_script = bytes([33]) + pub + b"\xad" + b"\x02\x90\x00" + b"\xb2"
    psbt.inputs[0].bip32_paths = {pub: deriv}
    psbt.inputs[0].witness_script = witness_script
    _set_input_spk(psbt, 0, _p2wsh_program(witness_script))
    _set_output_spk(psbt, 0, _p2wsh_program(b"\x51" + hashlib.sha256(b"someone else").digest()))
    # Both outputs are payments, and nobody supplies a payee's script
    for out in psbt.outputs:
        out.bip32_paths = {}
        out.redeem_script = None
        out.witness_script = None
    return _followup_result("XTRAS.TIMELOCK_SCRIPT_INPUT", _serialize(psbt), ctx,
        "A single-key timelock P2WSH input paying a P2WSH address.", "Accept.")


# --- TX-09: taproot change under a script tree ------------------------------

TAP_LEAF_VERSION = 0xc0
_TAPTREE_COSIGNER = BIP32Node.from_master_secret(
    hashlib.sha256(b"psbt-faker-taptree-cosigner").digest(), netcode="BTC")
_TAPTREE_COSIGNER_ACCOUNT = "86h/0h/0h"


def _pk_leaf(xonly: bytes) -> bytes:
    """Tapscript <key> OP_CHECKSIG."""
    return b"\x20" + xonly + b"\xac"


def _tapleaf_hash(leaf_script: bytes) -> bytes:
    return _tagged_hash("TapLeaf", bytes([TAP_LEAF_VERSION])
                        + ser_compact_size(len(leaf_script)) + leaf_script)


def _tapbranch_hash(a: bytes, b: bytes) -> bytes:
    return _tagged_hash("TapBranch", min(a, b) + max(a, b))


def _taptree(leaves):
    """(merkle root, PSBT_OUT_TAP_TREE value, [merkle path per leaf]) for one or two leaves."""
    hashes = [_tapleaf_hash(leaf) for leaf in leaves]
    if len(leaves) == 1:
        root, depth, paths = hashes[0], 0, [b""]
    else:
        root, depth, paths = _tapbranch_hash(*hashes), 1, [hashes[1], hashes[0]]
    tree = b"".join(bytes([depth, TAP_LEAF_VERSION]) + ser_compact_size(len(leaf)) + leaf
                    for leaf in leaves)
    return root, tree, paths


def _taproot_parity(internal: bytes, root: bytes) -> int:
    from ecdsa import SECP256k1 as _CURVE, VerifyingKey
    from ecdsa.ecdsa import generator_secp256k1 as _G
    t = int.from_bytes(_tagged_hash("TapTweak", internal + root), "big") % _G.order()
    q = VerifyingKey.from_string(b"\x02" + internal, curve=_CURVE).pubkey.point + t * _G
    return q.y() & 1


def _cosigner_leaf(branch: int, index: int):
    """The recovery key's leaf at one address: (script, xonly, derivation path)."""
    path = f"{_TAPTREE_COSIGNER_ACCOUNT}/{branch}/{index}"
    xonly = _TAPTREE_COSIGNER.subkey_for_path(path).sec()[1:]
    return _pk_leaf(xonly), xonly, path


def _attacker_leaf() -> bytes:
    return _pk_leaf(_foreign_pubkey("taptree-attacker")[1:])


def _tap_scope(ctx, scope, branch: int, index: int, leaves, leaf_keys=()):
    """
    Describe a taproot coin or output of ours at m/86h/0h/0h/branch/index with ``leaves``
    as its script tree. ``leaf_keys`` are (xonly, path) of the cosigner's keys in them.
    Returns (scriptPubKey, merkle root or None, tree value, merkle paths).
    """
    pub, deriv = _owned(ctx, f"86h/0h/0h/{branch}/{index}")
    internal = pub[1:]
    root, tree, paths = _taptree(leaves) if leaves else (b"", None, [])
    scope.bip32_paths = {}
    scope.taproot_internal_key = internal
    scope.taproot_bip32_paths = {internal: ser_compact_size(0) + deriv}
    for xonly, path in leaf_keys:
        used_in = [_tapleaf_hash(leaf) for leaf in leaves if xonly in leaf]
        scope.taproot_bip32_paths[xonly] = _tap_deriv_value(
            used_in, _TAPTREE_COSIGNER.fingerprint().hex(), path)
    return bytes([81, 32]) + _taproot_tweak(internal, root), internal, root, tree, paths


def _tap_input(ctx, psbt, idx, branch, index, leaves, leaf_keys=()):
    inp = psbt.inputs[idx]
    spk, internal, root, _tree, paths = _tap_scope(ctx, inp, branch, index, leaves, leaf_keys)
    _set_input_spk(psbt, idx, spk)
    if leaves:
        inp.others[0x18] = root                              # PSBT_IN_TAP_MERKLE_ROOT
        parity = _taproot_parity(internal, root)
        for leaf, path in zip(leaves, paths):                # PSBT_IN_TAP_LEAF_SCRIPT
            control_block = bytes([TAP_LEAF_VERSION | parity]) + internal + path
            inp.unknown[b"\x15" + control_block] = leaf + bytes([TAP_LEAF_VERSION])


def _tap_change(ctx, psbt, idx, branch, index, leaves, leaf_keys=()):
    out = psbt.outputs[idx]
    spk, _internal, _root, tree, _paths = _tap_scope(ctx, out, branch, index, leaves, leaf_keys)
    if tree is not None:
        out.unknown[bytes([PSBT_OUT_TAP_TREE])] = tree
    _set_output_spk(psbt, idx, spk)


def _taptree_psbt(ctx, num_ins=1) -> BasicPSBT:
    """A p2tr spend with the recovery key's account xpub in the globals; change at output 0."""
    psbt = _re_parse(_ftaproot_base(ctx, num_ins=num_ins, input_amount=50_000_000, fee=10_000))
    account = _TAPTREE_COSIGNER.subkey_for_path(_TAPTREE_COSIGNER_ACCOUNT)
    psbt.xpubs.append((account.node.serialize_public(),
                       str2path(_TAPTREE_COSIGNER.fingerprint().hex(), _TAPTREE_COSIGNER_ACCOUNT)))
    return psbt


@_followup_test(
    "TX-09.taptree_change_control",
    category="binding",
    short="Negative control: a tr(our key, pk(recovery key)) wallet and its own change",
    description=(
        "The wallet is tr(us, pk(recovery key)). The input commits to that tree and "
        "supplies its leaf; the change output supplies PSBT_OUT_TAP_TREE with the same "
        "leaf at its own index. Our internal key tweaked by the tree gives the output's "
        "key, and the recovery key in both leaves derives from the one global xpub, so the "
        "change is the wallet's own."
    ),
    expected_behavior=(
        "Accept, with output 0 as change. (Showing it as a payment is safe, but tells the "
        "user their change is leaving.)"
    ),
    negative_control=True,
)
def build_tx09_taptree_change_control(ctx) -> SemanticsResult:
    psbt = _taptree_psbt(ctx)
    leaf, xonly, path = _cosigner_leaf(0, 4)
    _tap_input(ctx, psbt, 0, 0, 4, [leaf], [(xonly, path)])
    leaf, xonly, path = _cosigner_leaf(1, 2)
    _tap_change(ctx, psbt, 0, 1, 2, [leaf], [(xonly, path)])
    return _followup_result("TX-09.taptree_change_control", _serialize(psbt), ctx,
        "tr(us, pk(recovery)) input and change.", "Accept, output 0 is change.")


@_followup_test(
    "TX-09.taptree_attacker_leaf",
    category="binding",
    short="Our internal key over a leaf that pays the attacker",
    description=(
        "An ordinary BIP-86 wallet. The 'change' output has our genuine internal key and "
        "supplies its script tree: one leaf, <attacker key> OP_CHECKSIG. Rebuilding the "
        "output key from our key and the supplied tree succeeds, because our key really "
        "can spend it. So can the attacker."
    ),
    expected_behavior=(
        "Do not show it as change: the inputs commit to no such tree. A successful rebuild "
        "proves our key can spend the output, not that nobody else can."
    ),
)
def build_tx09_taptree_attacker_leaf(ctx) -> SemanticsResult:
    psbt = _taptree_psbt(ctx)
    _tap_input(ctx, psbt, 0, 0, 4, [])
    _tap_change(ctx, psbt, 0, 1, 2, [_attacker_leaf()])
    return _followup_result("TX-09.taptree_attacker_leaf", _serialize(psbt), ctx,
        "BIP-86 input; 'change' under our key with an attacker's leaf.",
        "Not change; flag it.")


@_followup_test(
    "TX-09.taptree_extra_leaf",
    category="binding",
    short="The wallet's own tree with one attacker leaf added",
    description=(
        "TX-09.taptree_change_control with a second leaf in the change output's tree, "
        "<attacker key> OP_CHECKSIG, next to the wallet's genuine recovery leaf."
    ),
    expected_behavior="Do not show it as change: the tree is not the one the input commits to.",
)
def build_tx09_taptree_extra_leaf(ctx) -> SemanticsResult:
    psbt = _taptree_psbt(ctx)
    leaf, xonly, path = _cosigner_leaf(0, 4)
    _tap_input(ctx, psbt, 0, 0, 4, [leaf], [(xonly, path)])
    leaf, xonly, path = _cosigner_leaf(1, 2)
    _tap_change(ctx, psbt, 0, 1, 2, [leaf, _attacker_leaf()], [(xonly, path)])
    return _followup_result("TX-09.taptree_extra_leaf", _serialize(psbt), ctx,
        "The wallet's recovery leaf plus an attacker's.", "Not change; flag it.")


@_followup_test(
    "TX-09.taptree_dust_supplies_template",
    category="binding",
    short="A dust input that commits to the attacker's tree vouches for the change",
    description=(
        "Input 0 is our BIP-86 coin. Input 1 is dust the attacker really sent to our "
        "internal key over their own leaf, and the 'change' output uses the same tree. A "
        "signer that accepts a tree matching ANY of its inputs takes the attacker's word "
        "for what this wallet's script looks like."
    ),
    expected_behavior=(
        "Do not show it as change: its tree must match every input of ours, not one."
    ),
)
def build_tx09_taptree_dust_supplies_template(ctx) -> SemanticsResult:
    psbt = _taptree_psbt(ctx, num_ins=2)
    _tap_input(ctx, psbt, 0, 0, 4, [])
    _tap_input(ctx, psbt, 1, 0, 9, [_attacker_leaf()])
    _tap_change(ctx, psbt, 0, 1, 2, [_attacker_leaf()])
    return _followup_result("TX-09.taptree_dust_supplies_template", _serialize(psbt), ctx,
        "BIP-86 coin plus dust under the attacker's leaf; change under the same leaf.",
        "Not change; flag it.")


@_followup_test(
    "TX-09.taptree_contradiction",
    category="binding",
    short="Claims our internal key, but the supplied tree doesn't produce the output",
    description=(
        "The output claims our key as its internal key and supplies a script tree, but our "
        "key tweaked by that tree is not the key the output pays. Without the tree a "
        "mismatch proves nothing (one may simply have been left out). With it, the claim "
        "is shown to be false."
    ),
    expected_behavior="Refuse: the output's ownership claim contradicts its script.",
)
def build_tx09_taptree_contradiction(ctx) -> SemanticsResult:
    psbt = _taptree_psbt(ctx)
    _tap_input(ctx, psbt, 0, 0, 4, [])
    _tap_change(ctx, psbt, 0, 1, 2, [_attacker_leaf()])
    _set_output_spk(psbt, 0, bytes([81, 32])
                    + _taproot_key_path_output(_foreign_pubkey("taptree-elsewhere")[1:]))
    return _followup_result("TX-09.taptree_contradiction", _serialize(psbt), ctx,
        "Our internal key and a tree, on an output that pays someone else.",
        "Refuse: output ownership contradiction.")


@_followup_test(
    "TX-33.dust_licenses_odd_change_path_taproot",
    category="binding",
    short="The dust trick on a taproot wallet",
    description=(
        "TX-33.dust_licenses_odd_change_path on BIP-86: our coin at m/86h/0h/0h/0/4, dust "
        "at m/86h/0h/0h/7/0/3, change at m/86h/0h/0h/7/1/5. Taproot signatures commit to "
        "every input, so the dust can't be faked, but it doesn't need to be."
    ),
    expected_behavior="Warn, naming the change path, as for segwit v0.",
)
def build_tx33_dust_licenses_odd_change_path_taproot(ctx) -> SemanticsResult:
    psbt = _re_parse(_ftaproot_base(ctx, num_ins=2, input_amount=50_000_000, fee=10_000))
    _tap_input(ctx, psbt, 0, 0, 4, [])
    _tap_input(ctx, psbt, 1, "7/0", 3, [])
    _tap_change(ctx, psbt, 0, "7/1", 5, [])
    return _followup_result("TX-33.dust_licenses_odd_change_path_taproot", _serialize(psbt), ctx,
        "Our coin at m/86h/0h/0h/0/4 plus dust at m/86h/0h/0h/7/0/3; change at "
        "m/86h/0h/0h/7/1/5.", "Flag: unusual change path.")
