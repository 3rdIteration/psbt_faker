# Handoff note — psbt_faker → SeedSigner review agent

**Date:** 2026-09-17
**Scope rule (user directive):** NO changes were made to `seedsigner` in this work. Everything below lives in `psbt_faker`; the fork-side fixes are yours to apply after reviewing this repo.

## 1. What changed in psbt_faker this session

### New vectors (Phase 1) — 15 test IDs
- **TX-23.forged_output_claim** (+ `_V2` twin): change output claims our master fingerprint (`73c5da0a`) at m/84'/0'/0'/1/5, but the key is a stranger's. Re-derivation proves the claim false.
- **TX-23.forged_input_claim** (+ `_V2` twin): input scope carries an EXTRA bip32_derivation entry naming our fingerprint on a foreign key; the genuine entry is untouched (tx still signable).
- **TX-23.forged_taproot_claim**: P2TR change claims our fingerprint on an internal key we do not derive. v0-only (taproot context, m/86'/0'/0').
- **XTRAS.MISSING_UTXO** / **XTRAS.MISSING_UTXO_V2**: input with no UTXO data at all (v0) / BIP-370 v2 input without witness_utxo. Self-encoded (no twins).
- **XTRAS.V2_MISSING_PREVOUT**: v2 input has witness_utxo but no previous_txid/output_index. Self-encoded.
- **XTRAS.UNSUPPORTED_PSBT_VERSION** / **_VERSION_V2**: global version field = 1 (reserved) on a v0 container / = 3 on a v2 container. Self-encoded.
- **XTRAS.ANYONE_CAN_SPEND_OUTPUT** (+ `_V2` twin): output to witness version 2 — unaddressable, anyone-can-spend.
- **XTRAS.BARE_MULTISIG_OUTPUT** (+ `_V2` twin): output to a bare multisig script (no address form).
- **XTRAS.WITNESS_NONWITNESS_MISMATCH**: input ships BOTH witness_utxo and non_witness_utxo and they disagree (amount 100000 vs 200000, different scripts) — the real BIP-143 amount-binding attack.

### Pre-existing bug fixed: BIP-371 taproot derivation encoding
`_tap_deriv_value` in `psbt_faker/semantics_tests.py` was writing `<merkle_root 32B><xfp 4B><path>` — wrong. BIP-371 requires `<compact num_leaf_hashes><leaf hashes>*<xfp 4B><path>`. Fixed to emit the compact count + hash list (via `ser_compact_size`), and all call sites updated:
- TX-09.attacker_internal_key, TX-09.hidden_taptree, TX-21.taproot_claims_other, TX-22.taproot_surplus_internal_key, TX-22.mixed_path_maps(_input), TX-23.forged_taproot_claim.
- TX-21.taproot_claims_other relabel offsets corrected (xfp now at `[1:5]`, was `[32:36]`).
- `make_change_addr` p2tr branch in `psbt_faker/txn.py` now prepends the compact count byte (`ser_compact_size(0)`).

**Consequence for you:** every taproot vector's bytes changed. If the fork has any cached expectations keyed on old taproot derivation bytes, they are stale. All 7 taproot vectors now parse in embit (they did not before — embit rejected the malformed values).

### Vacuous vectors fixed (Phase 2)
- **TX-10**: was vacuous (outputs shared no visible prefix/suffix). Now the destination copies the first 4 program bytes of change → both addresses share HRP + leading visible bech32 chars (`bc1qcr8te4…`), middle differs. Trap is real again.
- **TX-14.cross_net**: was vacuous (derivation was plain mainnet). Now a mainnet tx whose INPUT derivation coin-type is explicitly `1h` (testnet) and change output coin-type explicitly `0h` (mainnet) — set regardless of context seed path.
- **XTRAS.NETWORK_HRP_MISMATCH**: was vacuous (ordinary bc1q output). Redesigned as a mixed-network tx: 2 inputs, input0 coin-type `0h`, input1 coin-type `1h`. Note: scriptPubKey bytes are network-agnostic — the derivation coin-type is the only cross-network signal in PSBT bytes.
- **TX-11.v0_bech32m / TX-11.v1_bech32**: reframed honestly as display-layer vectors — a pre-encoded wrong-variant address string planted in a non-standard global field (a PSBT carries scriptPubKey bytes, not addresses; the correct check is re-deriving display addresses from the witver).
- **`_overwrite_v2_output_script` bug fixed**: it only set `out.script`, which is NOT serialized in v0 (`psbt.py:323`). It now also patches `parsed_txn.vout[idx].scriptPubKey` and re-serializes the embedded txn. Affected TX-10 and TX-11.v1_bech32 (their traps were silently absent from the shipped bytes before this fix).

### Schema + docs (Phase 3)
- **test_vectors.json**: every entry now carries `expect_layer`:
  - `"none"` — normal vectors.
  - `"embit_parse"` — embit's `PSBT.parse()` refuses the bytes outright; no signer logic runs. Exactly: TX-04, TX-13.duplicate, XTRAS.TRUNCATED_PSBT.
  - `"display"` — parses and is signable; only visual verification is at risk. Exactly: TX-10, TX-11.v0_bech32m, TX-11.v1_bech32, TX-15.mismatch.
  - `"signer_semantic"` — embit parses; your semantic/spec checks must catch it (everything else).
  Documented in `how_to_use.per_test` and `how_to_use.fields`. This field is additive — the fork's suite ignores test_vectors.json, so nothing breaks if you don't consume it.
- **Root README catalog**: added all TX-21/TX-22/TX-23 rows + new XTRAS structural rows; corrected stale TX-10, TX-11.*, XTRAS.NETWORK_HRP_MISMATCH descriptions.

## 2. Verification status (all green)
- Generator: 8 normal + 89 malicious = **97 vectors**, no v2-assert failures.
- Round-trip pytest (`tests/test_semantics.py`): passes.
- Embit audit on all 97 shipped `.psbt` files: **94 parse**; the only 3 rejections are intentional parser-layer traps (TX-04 `ECError: Invalid public key`, TX-13.duplicate `PSBTError: Duplicated key`, XTRAS.TRUNCATED_PSBT `PSBTError: Failed to read 24 bytes`) — matching `expect_layer=embit_parse` exactly.
- Byte-level spot-checks confirmed the traps are present in serialized output (forged claim re-derivation mismatch, dual-UTXO disagreement, coin-type bytes 0x80000000/0x80000001 at path offset [8:12], BIP-371 `<count><xfp><path>` layout, TX-10 shared prefix).

## 3. Work needed on the fork side (`seedsigner/tests/psbt_suite_util.py`)

### a. Remove `vacuous=True` + update descriptions (6 entries)
| Vector | New reality | Suggested expectation |
|---|---|---|
| TX-10 | shares HRP + leading visible chars with change; middle differs | PARSES, no advisory — display-layer trap (full-address rendering is the check) |
| TX-14.cross_net | input coin-type 1h vs change 0h in one mainnet tx | REJECT_PARSER — **no existing RejectCode covers this**; recommend adding e.g. `RejectCode.NETWORK_MISMATCH` |
| XTRAS.NETWORK_HRP_MISMATCH | two inputs claiming different networks (0h / 1h) | same as above |
| TX-11.v0_bech32m | pre-encoded wrong-variant address string in non-standard field | PARSES — device must re-derive display addresses from scriptPubKey witver and ignore planted strings |
| TX-11.v1_bech32 | same, v1/taproot variant | same as above |

### b. Add Vector entries for vectors missing from VECTORS
47 psbt_faker IDs have no fork-side Vector entry. **This session's additions** (the ones you must add): the 15 Phase-1 IDs + their `_V2` twins listed in §1 — i.e. TX-23.forged_output_claim(_V2), TX-23.forged_input_claim(_V2), TX-23.forged_taproot_claim, XTRAS.MISSING_UTXO, XTRAS.MISSING_UTXO_V2, XTRAS.V2_MISSING_PREVOUT, XTRAS.UNSUPPORTED_PSBT_VERSION, XTRAS.UNSUPPORTED_PSBT_VERSION_V2, XTRAS.ANYONE_CAN_SPEND_OUTPUT(_V2), XTRAS.BARE_MULTISIG_OUTPUT(_V2), XTRAS.WITNESS_NONWITNESS_MISMATCH.

**Pre-existing gaps (triage at your discretion):** TX-04, TX-05, TX-13.duplicate/reorder/substitute/threshold, TX-19.* (all six; only the `_V2` twins of relative_time/height_far exist), TX-20.cltv_height/cltv_time/csv_relative.

Suggested mapping for the new ones:
| Vector | Expect | Code / advisory |
|---|---|---|
| TX-23.forged_output_claim(_V2) | REJECT_PARSER | `FORGED_OUTPUT_OWNERSHIP` (already exists) |
| TX-23.forged_input_claim(_V2) | REJECT_PARSER | `FORGED_INPUT_OWNERSHIP` (already exists) |
| TX-23.forged_taproot_claim | REJECT_PARSER | `FORGED_OUTPUT_OWNERSHIP` — requires x-only comparison after re-derivation; if the fork can't verify taproot claims yet, minimum bar is "do not label as change" |
| XTRAS.MISSING_UTXO / _V2 | REJECT_PARSER | `MISSING_UTXO` (already exists) |
| XTRAS.V2_MISSING_PREVOUT | REJECT_PARSER | `MISSING_UTXO` or a new code — BIP-370 requires the outpoint per input |
| XTRAS.UNSUPPORTED_PSBT_VERSION(_V2) | REJECT_PARSER | `UNSUPPORTED_PSBT_VERSION` (already exists) |
| XTRAS.ANYONE_CAN_SPEND_OUTPUT(_V2) | REJECT_PARSER | `UNDISPLAYABLE_OUTPUT` (already exists) — witver 2–16 is unaddressable |
| XTRAS.BARE_MULTISIG_OUTPUT(_V2) | REJECT_PARSER | `UNDISPLAYABLE_OUTPUT` (already exists) |
| XTRAS.WITNESS_NONWITNESS_MISMATCH | REJECT_PARSER | `UTXO_MISMATCH` or `INVALID_WITNESS_UTXO` — cross-check witness_utxo against non_witness_utxo.vout[input] when both present |

Amounts/outputs for each entry: read from `psbt_test_suite/test_vectors.json` (`math.input_amount`, `math.output_amount`, output count, owned outputs) — it is the source of truth and now carries `expect_layer` per vector.

### c. Taproot byte changes
If any fork test asserts on taproot derivation field bytes (TX-09.*, TX-21.taproot_claims_other, TX-22.taproot_surplus_internal_key, TX-22.mixed_path_maps*), update to the BIP-371 layout `<compact n><hashes>*<xfp 4B><path>`.

## 4. Files of record
- `psbt_faker/semantics_tests.py` — all builders (CRLF line endings).
- `psbt_faker/txn.py` — `make_change_addr` p2tr fix.
- `psbt_test_suite/generate.py` — `MALICIOUS_V2_SUBSET`, `_expect_layer()`, JSON emission.
- `psbt_test_suite/test_vectors.json` — regenerated, 97 entries with `expect_layer`.
- `README.md` — updated catalog table.

## 5. Follow-up (2026-09-18): vectors from the upstream SeedSigner PR review

New builders in `psbt_faker/semantics_tests.py` (106 vectors total now):
- **XTRAS.PREV_TX_TXID_MISMATCH** (+ `_V2`): legacy input whose non_witness_utxo was edited to claim 201,000 of a real 1,000,000 → shows a 1,000-sat fee for an 800,000-sat one. Upstream SeedSigner #995/#977.
- **XTRAS.LEGACY_P2SH_WITNESS_ONLY** *(multisig)*: legacy P2SH multisig input with only a witness_utxo (unprovable amount).
- **XTRAS.OP_RETURN_DIRECT_PUSH** (+ `_V2`, negative control, display layer): 40-byte direct-push OP_RETURN; a fixed `[3:]` slice drops the first byte. Upstream #965/#1003.
- **TX-24.xpub_fingerprint_mismatch** *(multisig)*: a cosigner's global xpub relabelled to a foreign fingerprint. Upstream #1040.
- **TX-21.ms_foreign_quorum**, **TX-21.ms_foreign_quorum_no_xpubs**, **TX-21.ms_honest_change_no_xpubs** (negative control), all *multisig*: change paid to a different m-of-n that still contains our key, with/without global xpubs. From the review thread on upstream #1032.

Generator bugs fixed:
- `OP_CLTV`/`OP_CSV` were `0xB2`/`0xB4`; correct values are `0xB1` (CHECKLOCKTIMEVERIFY) and `0xB2` (CHECKSEQUENCEVERIFY). TX-20.cltv_* encoded CSV and csv_relative encoded OP_NOP5.
- `_set_script_hash_output` built P2WSH as `0x0014 + hash160(script)` (a P2WPKH shape), so TX-20.cltv_height / csv_relative never committed to their script. Now `0x0020 + sha256(script)`.
- `build_xtras_mixed_input` spent its legacy supply tx by a single-SHA256 placeholder txid, so the non_witness_utxo was unprovable and a signer that verifies previous txs refused it for that instead of for the mixed inputs. It now uses the real txid. A scan of all 106 vectors confirms only the two PREV_TX_TXID_MISMATCH vectors carry a previous tx that does not hash to its txid.
