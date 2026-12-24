"""Round-trip sanity tests for semantics PSBT builders.

Every non-parser-robustness test ID is built and parsed through BasicPSBT to
verify the output bytes are structurally valid. Parser-robustness tests
(XTRAS.HUGE_WITNESS_STACK, XTRAS.TRUNCATED_PSBT, ENC-04.scope_beyond_tx) are
excluded because they are deliberately malformed. Multisig tests build against a deterministic
2-of-3 config derived from three master secrets (no BIP39 needed — the
builders only consume xpubs).

Run with: python3 -m pytest tests/test_semantics.py -v
"""

import hashlib
import io
import struct
import unittest
from psbt_faker.__init__ import _SemanticsCtx
from psbt_faker.bip32 import BIP32Node
from psbt_faker.psbt import BasicPSBT
from psbt_faker.semantics import list_tests
from psbt_faker.semantics_tests import _iter_psbt_records


SIM_XPUB = (
    "tpubD6NzVbkrYhZ4XzL5Dhayo67Gorv1YMS7j8pRUvVMd5odC2LBPLAygka9p7748JtSq82FNGPppFE"
    "z5xxZUdasBRCqJqXvUHq6xpnsMcYJzeh"
)


def _ms_config():
    """Deterministic 2-of-3 P2WSH config from three master secrets."""
    lines = ["Name: T", "Policy: 2 of 3", "Format: P2WSH", "",
             "Derivation: m/48h/0h/0h/2h", ""]
    for i in range(3):
        master = BIP32Node.from_master_secret(
            hashlib.sha256(f"ms-roundtrip-{i}".encode()).digest(), netcode="BTC")
        acct = master.subkey_for_path("48h/0h/0h/2h")
        lines.append(f"{master.fingerprint().hex().upper()}: "
                     f"{acct.node.extended_public_key(version=0x0488B21E)}")
    return "\n".join(lines) + "\n"


def _ms_nested_config():
    """Deterministic 2-of-3 P2SH-P2WSH config (BIP48 script type 1h)."""
    lines = ["Name: TN", "Policy: 2 of 3", "Format: P2SH-P2WSH", "",
             "Derivation: m/48h/0h/0h/1h", ""]
    for i in range(3):
        master = BIP32Node.from_master_secret(
            hashlib.sha256(f"ms-roundtrip-{i}".encode()).digest(), netcode="BTC")
        acct = master.subkey_for_path("48h/0h/0h/1h")
        lines.append(f"{master.fingerprint().hex().upper()}: "
                     f"{acct.node.extended_public_key(version=0x0488B21E)}")
    return "\n".join(lines) + "\n"


class TestSemanticsRoundTrip(unittest.TestCase):
    """Verify each semantics test produces a parseable PSBT."""

    def _build_ctx(self, ms_config=None, ms_nested_config=None):
        return _SemanticsCtx(
            xpub=SIM_XPUB, is_testnet=True, psbt_v2=False, segwit_in=True, wrapped=False,
            ms_config=ms_config, signing_mnemonic=None, signing_passphrase="",
            signing_xprv=None, signing_root_path=None, ms_nested_config=ms_nested_config,
        )

    def test_all_non_parser_robustness_roundtrip(self):
        """Build and parse every non-parser-robustness test."""
        tests = list_tests()
        skipped = []
        for t in tests:
            if not t.parses:
                skipped.append(t.test_id)
                continue
            if t.requires_xprv:
                skipped.append(t.test_id)
                continue
            if t.requires_multisig:
                ctx = self._build_ctx(_ms_config(), _ms_nested_config())
            else:
                ctx = self._build_ctx()
            result = t.build(ctx)
            # Verify the PSBT parses cleanly.
            BasicPSBT().parse(result.raw_psbt)

        print(f"\nSkipped {len(skipped)} tests (parser-robustness or requires xprv):")
        for s in skipped:
            print(f"  - {s}")


class TestEncodingVectors(unittest.TestCase):
    """The ENC-* vectors must actually contain the display/sign divergence.

    Each assertion pins the two competing sources of truth in the built
    bytes: what a permissive scope-reading parser shows vs what the
    authoritative transaction commits to.
    """

    def _build(self, test_id):
        t = next(t for t in list_tests() if t.test_id == test_id)
        return t.build(TestSemanticsRoundTrip()._build_ctx())

    def test_enc01_injected_v2_output_keys_diverge(self):
        r = self._build("ENC-01.v2_keys_in_v0")
        p = BasicPSBT().parse(r.raw_psbt)
        out_keys = [k for s, _, k, _ in _iter_psbt_records(r.raw_psbt) if s == 3]
        self.assertIn(b'\x03', out_keys)  # PSBT_OUT_AMOUNT (v2-only)
        self.assertIn(b'\x04', out_keys)  # PSBT_OUT_SCRIPT (v2-only)
        scope_spk = p.outputs[1].script
        global_spk = p.parsed_txn.vout[1].scriptPubKey
        self.assertIsNotNone(scope_spk)
        self.assertNotEqual(scope_spk, global_spk)

    def test_enc02_injected_sequence_diverges(self):
        r = self._build("ENC-02.v2_sequence_in_v0")
        p = BasicPSBT().parse(r.raw_psbt)
        self.assertEqual(p.inputs[0].sequence, 0xFFFFFFFF)
        self.assertEqual(p.parsed_txn.vin[0].nSequence, 0xFFFFFFFD)

    def test_enc03_fake_change_suppression(self):
        r = self._build("ENC-03.v2_keys_hide_change")
        p = BasicPSBT().parse(r.raw_psbt)
        self.assertEqual(len(p.outputs[1].bip32_paths), 1)
        self.assertNotEqual(p.outputs[1].script,
                            p.parsed_txn.vout[1].scriptPubKey)

    def test_enc04_extra_scope_rejected_by_strict_parse(self):
        r = self._build("ENC-04.scope_beyond_tx")
        self.assertFalse(r.parses)
        with self.assertRaises(Exception):
            BasicPSBT().parse(r.raw_psbt)

    def test_enc05_smuggled_global_tx_diverges(self):
        r = self._build("ENC-05.v0_tx_in_v2")
        p = BasicPSBT().parse(r.raw_psbt)
        self.assertEqual(p.version, 2)
        self.assertIsNotNone(p.txn)  # forbidden in v2, yet present
        self.assertNotEqual(p.outputs[1].script,
                            p.parsed_txn.vout[1].scriptPubKey)

    def test_enc06_outpoint_conflict(self):
        r = self._build("ENC-06.v2_outpoint_conflict")
        p = BasicPSBT().parse(r.raw_psbt)
        self.assertIsNotNone(p.inputs[0].previous_txid)
        self.assertIsNotNone(p.inputs[0].witness_utxo)
        n0e = sum(1 for s, _, k, _ in _iter_psbt_records(r.raw_psbt)
                  if s == 1 and k == b'\x0e')
        self.assertEqual(n0e, 1)

    def test_enc09_injected_prevtxid_closed_loop(self):
        from psbt_faker.ctransaction import CTransaction
        from psbt_faker.serialize import ser_uint256
        r = self._build("ENC-09.v2_prevtxid_in_v0")
        p = BasicPSBT().parse(r.raw_psbt)
        # v2-only previous_txid smuggled into the v0 input scope (exactly once)
        n0e = sum(1 for s, _, k, _ in _iter_psbt_records(r.raw_psbt)
                  if s == 1 and k == b'\x0e')
        self.assertEqual(n0e, 1)
        # closed loop: injected previous_txid == the EDITED non_witness_utxo txid
        prev = CTransaction()
        prev.deserialize(io.BytesIO(p.inputs[0].utxo))
        prev.rehash()
        self.assertEqual(p.inputs[0].previous_txid, prev.hash)
        # ...but it differs from the outpoint the signature commits to
        signed_txid = ser_uint256(p.parsed_txn.vin[0].prevout.hash)
        self.assertNotEqual(p.inputs[0].previous_txid, signed_txid)

    def test_enc10_injected_global_locktime_diverges(self):
        r = self._build("ENC-10.v2_global_locktime_in_v0")
        p = BasicPSBT().parse(r.raw_psbt)
        fb = [v for s, _, k, v in _iter_psbt_records(r.raw_psbt)
              if s == 0 and k == b'\x03']
        self.assertEqual(len(fb), 1)
        self.assertEqual(struct.unpack('<I', fb[0])[0], 800_000)
        self.assertEqual(p.parsed_txn.nLockTime, 0)

    def test_enc07_duplicate_witness_utxo(self):
        r = self._build("ENC-07.duplicate_conflicting_utxo")
        n = sum(1 for s, _, k, _ in _iter_psbt_records(r.raw_psbt)
                if s == 1 and k == b'\x01')
        self.assertEqual(n, 2)

    def test_enc08_nonminimal_keylen_parses_same_content(self):
        r = self._build("ENC-08.nonminimal_keylen")
        self.assertIn(b'\xfd\x01\x00\x01', r.raw_psbt)
        p = BasicPSBT().parse(r.raw_psbt)
        self.assertIsNotNone(p.inputs[0].witness_utxo)
        # canonical twin: re-serialize must be shorter and equal-content
        import io as _io
        buf = _io.BytesIO()
        p.serialize(buf)
        self.assertLess(len(buf.getvalue()), len(r.raw_psbt))
        self.assertEqual(BasicPSBT().parse(buf.getvalue()).inputs[0].witness_utxo,
                         p.inputs[0].witness_utxo)


def _p2wsh_program(script):
    return b"\x00\x20" + hashlib.sha256(script).digest()


def _p2sh_spk(script):
    from psbt_faker.helpers import hash160
    return b"\xa9\x14" + hash160(script) + b"\x87"


class TestNestedMultisig(unittest.TestCase):
    """fake_ms_txn's p2sh-p2wsh shape, and the two-layer XTRAS.MS_NESTED_* traps."""

    def _build(self, test_id):
        t = next(t for t in list_tests() if t.test_id == test_id)
        ctx = TestSemanticsRoundTrip()._build_ctx(_ms_config(), _ms_nested_config())
        return BasicPSBT().parse(t.build(ctx).raw_psbt)

    def _input_spk(self, p):
        from psbt_faker.ctransaction import CTransaction
        prev = CTransaction()
        prev.deserialize(io.BytesIO(p.inputs[0].utxo))
        return prev.vout[p.parsed_txn.vin[0].prevout.n].scriptPubKey

    def test_honest_nested_input_and_change_commit_in_both_layers(self):
        p = self._build("XTRAS.MS_NESTED_HONEST")
        inp = p.inputs[0]
        self.assertEqual(inp.redeem_script, _p2wsh_program(inp.witness_script))
        self.assertEqual(self._input_spk(p), _p2sh_spk(inp.redeem_script))
        out = p.outputs[0]
        self.assertEqual(out.redeem_script, _p2wsh_program(out.witness_script))
        self.assertEqual(p.parsed_txn.vout[0].scriptPubKey, _p2sh_spk(out.redeem_script))

    def test_wrong_witness_script_breaks_only_the_inner_layer(self):
        p = self._build("XTRAS.MS_NESTED_WRONG_WITNESS_SCRIPT")
        inp = p.inputs[0]
        self.assertEqual(self._input_spk(p), _p2sh_spk(inp.redeem_script))
        self.assertNotEqual(inp.redeem_script, _p2wsh_program(inp.witness_script))

    def test_wrong_redeem_script_breaks_only_the_outer_layer(self):
        p = self._build("XTRAS.MS_NESTED_WRONG_REDEEM_SCRIPT")
        inp = p.inputs[0]
        self.assertEqual(inp.redeem_script, _p2wsh_program(inp.witness_script))
        self.assertNotEqual(self._input_spk(p), _p2sh_spk(inp.redeem_script))

    def test_nested_tests_need_a_nested_config(self):
        t = next(t for t in list_tests() if t.test_id == "XTRAS.MS_NESTED_HONEST")
        with self.assertRaises(ValueError):
            t.build(TestSemanticsRoundTrip()._build_ctx(_ms_config()))
        # A nested --multisig file works on its own
        t.build(TestSemanticsRoundTrip()._build_ctx(_ms_nested_config()))


class TestFollowupVectorsAreDeterministic(unittest.TestCase):
    """The 2026-10-31 builders run with a per-test seeded RNG: a rebuild is identical."""

    IDS = [
        "XTRAS.OP_RETURN_RUNESTONE", "XTRAS.STRAY_REDEEM_SCRIPT", "XTRAS.WRONG_REDEEM_SCRIPT",
        "XTRAS.NESTED_CHANGE_NO_REDEEM", "TX-21.nested_bare_p2sh_claims_us_pays_other",
        "XTRAS.FOREIGN_INPUT_BAD_SCRIPT", "XTRAS.MS_NESTED_WRONG_WITNESS_SCRIPT",
        "TX-33.dust_licenses_odd_change_path", "TX-14.wrong_network_keys",
        "XTRAS.TIMELOCK_SCRIPT_INPUT",
    ]

    def test_rebuild_is_identical(self):
        for test_id in self.IDS:
            t = next(t for t in list_tests() if t.test_id == test_id)
            ctx = TestSemanticsRoundTrip()._build_ctx(_ms_config(), _ms_nested_config())
            self.assertEqual(t.build(ctx).raw_psbt, t.build(ctx).raw_psbt, test_id)


if __name__ == "__main__":
    unittest.main()
