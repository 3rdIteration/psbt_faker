"""Registry and helpers for transaction-semantics test PSBTs.

This module exposes a small registry of "semantics test cases" — PSBT
shapes that exemplify the binding / coverage defects catalogued in the
``TX_SEMANTICS.md`` audit reference (TX-01 … TX-22) plus a handful of
additional dangerous / malformed PSBT shapes (``XTRAS.*``).

Each test is a Python function registered via :func:`semantics_test`.  The
CLI flag ``-S`` / ``--semantics-test`` selects one test by ID and invokes
its builder; the builder returns a :class:`SemanticsResult` containing the
raw PSBT bytes plus a short description string used in the console output.

Builders must not raise; they should always emit a PSBT (binary or base64)
that round-trips through :class:`psbt_faker.psbt.BasicPSBT` except for the
deliberate parser-robustness tests registered with ``parses=False``.
"""

from __future__ import annotations

import dataclasses
from typing import Callable, Dict, List, Optional, Tuple


# ----------------------------------------------------------------------------
# Result type
# ----------------------------------------------------------------------------


@dataclasses.dataclass
class SemanticsResult:
    """Output of a registered semantics-test builder."""

    test_id: str
    raw_psbt: bytes
    description: str
    expected_behavior: str
    display_outputs: List[Tuple[int, str, bool]]
    parses: bool = True
    notes: Optional[str] = None
    malicious_outputs: Optional[List[int]] = None


# ----------------------------------------------------------------------------
# Registry
# ----------------------------------------------------------------------------


BuilderFn = Callable[..., SemanticsResult]

_REGISTRY: Dict[str, "SemanticsTest"] = {}


@dataclasses.dataclass
class SemanticsTest:
    test_id: str
    category: str
    short: str
    description: str
    expected_behavior: str
    requires_xprv: bool
    requires_multisig: bool
    parses: bool
    build: BuilderFn
    # True for a PSBT that is protocol-correct and must NOT be flagged — the
    # control that proves a signer isn't just warning on everything. Every
    # test registered before this field existed is a trap (signing/accepting
    # it is the bug), so the default preserves that reading for all of them;
    # only a test that sets this explicitly inverts the render/JSON polarity
    # in psbt_test_suite/generate.py (see NEGATIVE_CONTROL branch there).
    negative_control: bool = False


def semantics_test(
    test_id: str,
    *,
    category: str,
    short: str,
    description: str,
    expected_behavior: str,
    requires_xprv: bool = False,
    requires_multisig: bool = False,
    parses: bool = True,
    negative_control: bool = False,
) -> Callable[[BuilderFn], BuilderFn]:
    """Decorator to register a builder under ``test_id``."""

    def _wrap(fn: BuilderFn) -> BuilderFn:
        if test_id in _REGISTRY:
            raise RuntimeError(f"duplicate semantics test id: {test_id}")
        _REGISTRY[test_id] = SemanticsTest(
            test_id=test_id,
            category=category,
            short=short,
            description=description,
            expected_behavior=expected_behavior,
            requires_xprv=requires_xprv,
            requires_multisig=requires_multisig,
            parses=parses,
            build=fn,
            negative_control=negative_control,
        )
        return fn

    return _wrap


def get_test(test_id: str) -> SemanticsTest:
    if test_id not in _REGISTRY:
        raise KeyError(
            f"unknown semantics test '{test_id}' — use --list-semantics-tests to see options"
        )
    return _REGISTRY[test_id]


def list_tests() -> List[SemanticsTest]:
    return sorted(_REGISTRY.values(), key=lambda t: (t.category, t.test_id))


# ----------------------------------------------------------------------------
# Shared helpers used by the builder functions
# ----------------------------------------------------------------------------


def xfp_to_hex(xfp) -> str:
    """Normalise a fingerprint value to its 8-char uppercase hex string form."""

    if isinstance(xfp, bytes):
        return xfp.hex()
    if isinstance(xfp, int):
        return f"{xfp:08x}"
    return str(xfp)


def derive_at_path(account_key, subpath: str):
    """Derive ``account_key/subpath`` and return the resulting :class:`BIP32Node`."""

    return account_key.subkey_for_path(subpath)


def op_return_script(data: bytes) -> bytes:
    """Encode ``OP_RETURN <push data>`` for arbitrary ``data``."""

    n = len(data)
    if n < 76:
        return bytes([0x6a, n]) + data
    if n < 256:
        return bytes([0x6a, 0x4c, n]) + data
    return bytes([0x6a, 0x4d]) + n.to_bytes(2, "little") + data


def foreign_xpub_xfp(seed_byte: int = 0x42) -> bytes:
    """Return a deterministic 4-byte foreign fingerprint for tests."""

    return bytes([(seed_byte >> 24) & 0xFF, (seed_byte >> 16) & 0xFF,
                  (seed_byte >> 8) & 0xFF, seed_byte & 0xFF])