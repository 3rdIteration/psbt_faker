#!/usr/bin/env python3
#
# To use this, install with:
#
#   pip install --editable .
#
# That will create the command "psbt_faker" in your path... or just use "./main.py ..." here
#
#
import click
from binascii import b2a_hex as _b2a_hex
from base64 import b64encode
from decimal import Decimal
from .txn import fake_ms_txn, fake_txn, ADDR_STYLES
from .multisig import from_simple_text
from .psbt import BasicPSBT
from .signing import derive_signing_node, sign_psbt, SigningError
from .helpers import parse_origin_string
# Import semantics_tests to register all test builders.
from . import semantics_tests  # noqa: F401

b2a_hex = lambda a: str(_b2a_hex(a), 'ascii')
#xfp2hex = lambda a: b2a_hex(a[::-1]).upper()

SIM_XPUB = 'tpubD6NzVbkrYhZ4XzL5Dhayo67Gorv1YMS7j8pRUvVMd5odC2LBPLAygka9p7748JtSq82FNGPppFEz5xxZUdasBRCqJqXvUHq6xpnsMcYJzeh'


def _write_qr_gif(psbt_bytes, gif_path, density, delay_ms, target_size=None):
    """Render PSBT bytes as an animated UR2 QR GIF and report the frame count."""
    from .qr_gif import psbt_to_gif
    n = psbt_to_gif(psbt_bytes, gif_path, density=density, delay_ms=delay_ms, target_size=target_size)
    print(f"Animated QR GIF written to {gif_path} ({n} frames)")


class _SemanticsCtx:
    """Context object passed to semantics test builders."""

    def __init__(self, xpub, is_testnet, psbt_v2, segwit_in, wrapped, ms_config,
                 signing_mnemonic, signing_passphrase, signing_xprv, signing_root_path,
                 seed_xfp=None, seed_path=None,
                 wrapped_xpub=None, wrapped_seed_path=None, ms_nested_config=None):
        # ``wrapped_xpub`` / ``wrapped_seed_path``: the seed's BIP49 account, for tests
        #   that need p2sh-p2wpkh inputs alongside a native segwit ``xpub``. Builders
        #   fall back to ``xpub`` / ``seed_path`` when unset.
        # ``ms_nested_config``: a P2SH-P2WSH multisig config (BIP48 script type 1h),
        #   for tests that need nested segwit multisig alongside a P2WSH
        #   ``ms_config``. Builders fall back to ``ms_config`` when it is nested.
        self.xpub = xpub
        self.is_testnet = is_testnet
        self.psbt_v2 = psbt_v2
        self.segwit_in = segwit_in
        self.wrapped = wrapped
        self.ms_config = ms_config
        self.signing_mnemonic = signing_mnemonic
        self.signing_passphrase = signing_passphrase
        self.signing_xprv = signing_xprv
        self.signing_root_path = signing_root_path
        self.seed_xfp = seed_xfp
        self.seed_path = seed_path
        self.wrapped_xpub = wrapped_xpub
        self.wrapped_seed_path = wrapped_seed_path
        self.ms_nested_config = ms_nested_config

    def fake_txn_kwargs(self):
        """Return kwargs to pass to fake_txn() for seed-origin override."""
        kw = {}
        if self.seed_xfp is not None:
            kw['master_xfp'] = self.seed_xfp
        if self.seed_path is not None:
            kw['master_origin'] = self.seed_path
        return kw


def _run_semantics_test(test_id, out_psbt, xpub, is_testnet, psbt_v2, segwit_in, wrapped,
                        ms_config, signing_mnemonic, signing_passphrase, signing_xprv,
                        signing_root_path, signed_psbt, final_txn, no_finalize, base64,
                        seed_xfp=None, seed_path=None, gif_path=None, qr_density='medium',
                        gif_delay=300, target_size=None):
    """Dispatch a semantics test builder and write the output PSBT."""

    from .semantics import get_test
    from decimal import Decimal

    try:
        test = get_test(test_id)
    except KeyError as exc:
        raise click.ClickException(str(exc)) from exc

    # Validate preconditions.
    if test.requires_xprv and not signing_xprv:
        raise click.ClickException(
            f"Test {test_id} requires --signing-xprv to construct a realistic shape")
    if test.requires_multisig and not ms_config:
        raise click.ClickException(f"Test {test_id} requires --multisig config file")

    ctx = _SemanticsCtx(
        xpub=xpub, is_testnet=is_testnet, psbt_v2=psbt_v2, segwit_in=segwit_in, wrapped=wrapped,
        ms_config=ms_config, signing_mnemonic=signing_mnemonic,
        signing_passphrase=signing_passphrase, signing_xprv=signing_xprv,
        signing_root_path=signing_root_path, seed_xfp=seed_xfp, seed_path=seed_path,
    )

    try:
        result = test.build(ctx)
    except Exception as exc:
        raise click.ClickException(f"Semantics test {test_id} failed: {exc}") from exc

    # Print the test header.
    print()
    print(f"=== Semantics test {result.test_id}: {test.short} ===")
    print(result.description)
    print()
    print("Correct signer behavior:")
    for line in result.expected_behavior.split("\n"):
        if line.strip():
            print(f"  {line.strip()}")
    if result.notes:
        print()
        print(f"Note: {result.notes}")

    # Sign the PSBT if signing credentials were provided.
    raw_psbt = result.raw_psbt
    signed_bytes = None
    final_tx_bytes = None
    final_tx_obj = None

    signing_requested = bool(signing_mnemonic or signing_xprv)
    if signing_root_path and not signing_requested:
        raise click.UsageError('--signing-root-path requires signing credentials')
    if signed_psbt and not signing_requested:
        raise click.UsageError('--signed-psbt requires signing credentials')
    if final_txn and not signing_requested:
        raise click.UsageError('--final-txn requires signing credentials')
    if no_finalize and not signing_requested:
        raise click.UsageError('--no-finalize is only applicable when signing')
    if signing_mnemonic and signing_xprv:
        raise click.UsageError('Provide either --signing-mnemonic or --signing-xprv, not both')
    if final_txn and no_finalize:
        raise click.UsageError('--final-txn cannot be used together with --no-finalize')

    if signing_requested:
        netcode = 'XTN' if is_testnet else 'BTC'
        try:
            signing_node = derive_signing_node(
                mnemonic=signing_mnemonic,
                passphrase=signing_passphrase,
                xprv=signing_xprv,
                netcode=netcode,
                root_path=signing_root_path,
            )
        except SigningError as exc:
            raise click.ClickException(str(exc)) from exc

        psbt_obj = BasicPSBT()
        psbt_obj.parse(raw_psbt)
        try:
            psbt_obj, final_tx_obj = sign_psbt(psbt_obj, signing_node, finalize=not no_finalize)
        except SigningError as exc:
            raise click.ClickException(str(exc)) from exc
        signed_bytes = psbt_obj.as_bytes()
        if final_tx_obj is not None:
            final_tx_bytes = final_tx_obj.serialize_with_witness()

    def _write_psbt(handle, payload):
        handle.write(b64encode(payload) if base64 else payload)

    if signing_requested:
        if signed_psbt:
            _write_psbt(out_psbt, raw_psbt)
            _write_psbt(signed_psbt, signed_bytes)
        else:
            _write_psbt(out_psbt, signed_bytes)
    else:
        _write_psbt(out_psbt, raw_psbt)

    if signing_requested and final_txn and final_tx_bytes is not None:
        final_txn.write(final_tx_bytes)

    # Print the output summary.
    print()
    total_in = sum(amt for amt, _, chg in result.display_outputs if not chg)
    total_chg = sum(amt for amt, _, chg in result.display_outputs if chg)
    fee = 0
    if result.display_outputs:
        # Rough estimate from the PSBT.
        try:
            p = BasicPSBT().parse(raw_psbt)
            if p.parsed_txn is not None:
                total_inputs = sum(100_000 for _ in p.parsed_txn.vin)  # placeholder
                total_outputs = sum(o.nValue for o in p.parsed_txn.vout)
                fee = max(0, total_inputs - total_outputs)
            else:
                total_outputs = sum(o.amount if o.amount is not None else 0 for o in p.outputs)
        except Exception:
            pass

    malicious_set = set(result.malicious_outputs or [])
    print(f"\nFake PSBT would send {((sum(amt for amt, _, _ in result.display_outputs))/Decimal(1E8))} BTC to:")
    lines = []
    for idx, (amt, dest, chg) in enumerate(result.display_outputs):
        if idx in malicious_set:
            label = '  *** MALICIOUS CHANGE — tampered derivation path ***'
        elif chg:
            label = ' (change back)'
        else:
            label = ''
        lines.append(" %.8f => %s%s" % (Decimal(amt)/Decimal(1E8), dest, label))
    print('\n'.join(lines))
    if fee:
        print(" %.8f => miners fee" % (Decimal(fee)/Decimal(1E8)))

    if signing_requested:
        if signed_psbt:
            print(f"\nUnsigned PSBT written to {out_psbt.name}")
            print(f"Signed PSBT written to {signed_psbt.name}")
        else:
            print(f"\nSigned PSBT written to {out_psbt.name}")
        if final_txn and final_tx_bytes is not None:
            print(f"Final transaction written to {final_txn.name}")
        elif final_tx_obj is not None:
            txid = final_tx_obj.calc_sha256(with_witness=True)
            if txid is not None:
                print(f"Final transaction txid: {txid:064x}")
    else:
        print(f"\nPSBT to be signed: {out_psbt.name}", end='\n\n')

    if gif_path and raw_psbt:
        _write_qr_gif(raw_psbt, gif_path, qr_density, gif_delay, target_size)


@click.command()
@click.argument('out_psbt', type=click.File('wb'), metavar="OUTPUT.PSBT", required=False)
@click.argument('xpub', type=str, default=SIM_XPUB, required=False)
@click.option('--num-ins', '-i', help="Number of inputs (default 1)", default=1)
@click.option('--num-outs', '-o', help="Number of all txn outputs (default 2)", default=2)
@click.option('--num-change', '-c', help="Number of change outputs (default 1) from num-outs", default=1)
@click.option('--fee', '-f', help="Miner's fee in Satoshis", default=1000)
@click.option('--psbt2', '-2', help="Make PSBTv2", is_flag=True, default=False)
@click.option('--segwit', '-s', help="[SS] Make inputs be segwit style", is_flag=True, default=False)
@click.option('--wrapped', '-w', help="[SS] Make inputs be wrapped segwit style (requires --segwit flag)", is_flag=True, default=False)
@click.option('--styles', '-a',  help="Output address style (multiple ok). If multisig only applies to non-change addresses.", multiple=True, default=None, type=click.Choice(ADDR_STYLES))
@click.option('--base64', '-6', help="Output base64 (default binary)", is_flag=True, default=False)
@click.option('--testnet', '-t', help="Assume testnet4 addresses (default mainnet)", is_flag=True, default=False)
@click.option('--partial', '-p', help="[SS] Change first input so its different XPUB and result cannot be finalized", is_flag=True, default=False)
@click.option('--zero-xfp', '-z', help="[SS] Provide zero XFP and junk XPUB (cannot be signed, but should be decodable)", is_flag=True, default=False)
@click.option('--multisig', '-m', type=click.File('rt'), metavar="config.txt", help="[MS] CC Multisig config file (text)", default=None)
@click.option('--locktime', '-l', help="nLocktime value (default 0), use 'current' to fetch best block height from mempool.space", default="0")
@click.option('--input-amount', '-n', help="Size of each input in sats (default 100k sats each input)", default=100000)
@click.option('--incl-xpubs', '-I',  help="[MS] Include XPUBs in PSBT global section", is_flag=True, default=False)
@click.option('--seed-origin', help="[SS] Override the fingerprint/derivation recorded in PSBT inputs (format XFP/path)", default=None)
@click.option('--signing-mnemonic', help="BIP39 mnemonic used to derive signing keys", default=None)
@click.option('--signing-passphrase', help="Optional BIP39 passphrase", default="", show_default=True)
@click.option('--signing-xprv', help="Extended private key used for signing", default=None)
@click.option('--signing-root-path', help="Derivation path applied to the signing key before matching fingerprints", default=None)
@click.option('--signed-psbt', type=click.File('wb'), metavar="SIGNED.PSBT", help="Write the signed PSBT to a separate file", default=None)
@click.option('--final-txn', type=click.File('wb'), metavar="SIGNED.TXN", help="Write the fully signed transaction to this file", default=None)
@click.option('--no-finalize', is_flag=True, help="Add partial signatures without finalizing scripts/witnesses", default=False)
@click.option('--semantics-test', '-S', type=str, metavar="TEST_ID", help="[SEM] Generate a semantics test PSBT (use --list-semantics-tests to see options)", default=None)
@click.option('--list-semantics-tests', is_flag=True, help="[SEM] List all available semantics tests and exit")
@click.option('--gif', 'gif_path', type=str, metavar="OUT.GIF", help="[QR] Also write an animated GIF of UR2 QR frames for the PSBT (requires qrcode+Pillow)")
@click.option('--qr-density', type=click.Choice(['low', 'medium', 'high']), default='medium', show_default=True, help="[QR] Fragment bytes per frame: low=10, medium=30, high=120")
@click.option('--gif-delay', type=int, metavar="MS", default=300, show_default=True, help="[QR] Milliseconds each QR frame is shown in the GIF")
@click.option('--qr-size', type=int, metavar="PX", default=None, help="[QR] Target square pixel size for rendered QR frames (default auto)")
@click.option('--mnemonic', 'mnemonic_words', type=str, metavar="'w1 w2 ...'", help="[KEY] BIP39 mnemonic to derive the account xpub + fingerprint from (instead of passing an XPUB)")
@click.option('--passphrase', type=str, default="", show_default=True, help="[KEY] Optional BIP39 passphrase for --mnemonic")
@click.option('--mnemonic-qr', 'mnemonic_qr_path', type=str, metavar="OUT.PNG", help="[KEY] Write a scannable QR PNG of the BIP39 mnemonic (requires qrcode+Pillow)")
def main(num_ins, num_change, num_outs, out_psbt, testnet, xpub, segwit, fee, styles, base64,
         partial, zero_xfp, multisig, locktime, input_amount, psbt2, incl_xpubs, wrapped,
         seed_origin, signing_mnemonic, signing_passphrase, signing_xprv, signing_root_path,
         signed_psbt, final_txn, no_finalize, semantics_test, list_semantics_tests,
         gif_path, qr_density, gif_delay, qr_size, mnemonic_words, passphrase, mnemonic_qr_path):
    '''Construct a valid PSBT which spends non-existant BTC to random addresses!'''

    # Handle --list-semantics-tests before any other logic.
    if list_semantics_tests:
        from .semantics import list_tests
        tests = list_tests()
        print(f"Available semantics tests ({len(tests)} total):\n")
        current_cat = None
        for t in tests:
            if t.category != current_cat:
                current_cat = t.category.upper()
                print(f"\n--- {current_cat} ---\n")
            xprv_note = "  [requires --signing-xprv]" if t.requires_xprv else ""
            msig_note = "  [requires --multisig config]" if t.requires_multisig else ""
            parses_note = "  [parser-robustness — may not round-trip]" if not t.parses else ""
            print(f"  {t.test_id:40s} {t.short}{xprv_note}{msig_note}{parses_note}")
            print(f"    {t.description[:120]}{'...' if len(t.description) > 120 else ''}")
        return

    # --- Derive key material from a BIP39 mnemonic (optional) ---
    derived = None  # (xpub_str, master_fingerprint_bytes, derivation_path_str)
    if mnemonic_words:
        if seed_origin:
            raise click.UsageError('--mnemonic cannot be combined with --seed-origin')
        if zero_xfp:
            raise click.UsageError('--mnemonic cannot be combined with --zero-xfp')
        if xpub and xpub != SIM_XPUB:
            raise click.UsageError('Provide either an XPUB or --mnemonic, not both')
        from .signing import derive_account_from_mnemonic
        derived = derive_account_from_mnemonic(
            mnemonic_words, passphrase, testnet=testnet, segwit_in=segwit, wrapped=wrapped)
        dxpub, dxfp, dpath = derived
        print("\nDerived account from mnemonic:")
        print(f"  master fingerprint : {dxfp.hex().upper()}")
        print(f"  account path       : m/{dpath}")
        print(f"  account xpub       : {dxpub}\n")

    if mnemonic_qr_path:
        if not mnemonic_words:
            raise click.UsageError('--mnemonic-qr requires --mnemonic')
        from .qr_gif import render_qr_png
        phrase = ' '.join(mnemonic_words.strip().split())
        render_qr_png(phrase, mnemonic_qr_path, target_size=qr_size)
        print(f"Mnemonic QR written to {mnemonic_qr_path}")

    # Standalone: only a mnemonic (QR and/or derived info), no PSBT requested.
    if derived and out_psbt is None and not semantics_test:
        return

    # Handle --semantics-test dispatch.
    if semantics_test:
        parsed_seed_origin = None
        if seed_origin:
            try:
                parsed_seed_origin = parse_origin_string(seed_origin)
            except ValueError as exc:
                raise click.UsageError(f'invalid --seed-origin value: {exc}') from exc
        eff_xpub, eff_seed_xfp, eff_seed_path = xpub, None, None
        if parsed_seed_origin:
            eff_seed_xfp, eff_seed_path = parsed_seed_origin
        if derived:
            eff_xpub, eff_seed_xfp, eff_seed_path = derived
        _run_semantics_test(
            test_id=semantics_test,
            out_psbt=out_psbt,
            xpub=eff_xpub,
            is_testnet=testnet,
            psbt_v2=psbt2,
            segwit_in=segwit,
            wrapped=wrapped,
            ms_config=multisig.read() if multisig else None,
            signing_mnemonic=signing_mnemonic,
            signing_passphrase=signing_passphrase,
            signing_xprv=signing_xprv,
            signing_root_path=signing_root_path,
            signed_psbt=signed_psbt,
            final_txn=final_txn,
            no_finalize=no_finalize,
            base64=base64,
            seed_xfp=eff_seed_xfp,
            seed_path=eff_seed_path,
            gif_path=gif_path,
            qr_density=qr_density,
            gif_delay=gif_delay,
            target_size=qr_size,
        )
        return

    # --- Original flow below here ---
    if locktime == "current":
        try:
            import urllib.request
            u = urllib.request.urlopen("https://mempool.space/api/blocks/tip/height")
            locktime = int(u.read().decode())
        except:
            locktime = 0
    else:
        locktime = int(locktime)

    if seed_origin and multisig:
        raise click.UsageError('--seed-origin is only supported for single-sig transactions')

    parsed_seed_origin = None
    if seed_origin:
        try:
            parsed_seed_origin = parse_origin_string(seed_origin)
        except ValueError as exc:
            raise click.UsageError(f'invalid --seed-origin value: {exc}') from exc

    sanitized_xpub = xpub

    if multisig:
        ms_config = multisig.read()
        name, af, keys, M, N = from_simple_text(ms_config.split("\n"))
        psbt, outs = fake_ms_txn(num_ins, num_outs, M, keys, fee=fee, locktime=locktime,
                                 change_outputs=list(range(num_change)), outstyles=styles,
                                 input_amount=input_amount, psbt_v2=psbt2, change_af=af,
                                 incl_xpubs=incl_xpubs, is_testnet=testnet)
    else:
        if zero_xfp:
            xpub = None

        origin_from_xpub = None
        if xpub:
            sanitized_xpub = xpub.strip()
            if sanitized_xpub.startswith('['):
                close_idx = sanitized_xpub.find(']')
                if close_idx == -1:
                    raise click.UsageError('invalid origin info in XPUB argument')
                origin_info = sanitized_xpub[1:close_idx]
                sanitized_xpub = sanitized_xpub[close_idx + 1:]
                try:
                    origin_from_xpub = parse_origin_string(origin_info)
                except ValueError as exc:
                    raise click.UsageError(f'invalid origin info in XPUB: {exc}') from exc

        seed_xfp = None
        seed_path = None
        if origin_from_xpub:
            seed_xfp, seed_path = origin_from_xpub
        if parsed_seed_origin:
            override_xfp, override_path = parsed_seed_origin
            seed_xfp = override_xfp
            if override_path is not None:
                seed_path = override_path

        if zero_xfp and parsed_seed_origin:
            raise click.UsageError('--seed-origin cannot be combined with --zero-xfp')

        # Mnemonic-derived key material takes precedence (validated exclusive above).
        if derived:
            sanitized_xpub, seed_xfp, seed_path = derived

        psbt, outs = fake_txn(num_ins, num_outs, master_xpub=(sanitized_xpub if (xpub or derived) else None), fee=fee,
                              segwit_in=segwit, outstyles=styles, locktime=locktime,
                              partial=partial, is_testnet=testnet, wrapped=wrapped,
                              change_outputs=list(range(num_change)),
                              psbt_v2=psbt2, input_amount=input_amount,
                              master_xfp=seed_xfp, master_origin=seed_path)

    signing_requested = bool(signing_mnemonic or signing_xprv)
    if signing_root_path and not signing_requested:
        raise click.UsageError('--signing-root-path requires signing credentials')
    if signed_psbt and not signing_requested:
        raise click.UsageError('--signed-psbt requires signing credentials')
    if final_txn and not signing_requested:
        raise click.UsageError('--final-txn requires signing credentials')
    if no_finalize and not signing_requested:
        raise click.UsageError('--no-finalize is only applicable when signing')
    if signing_mnemonic and signing_xprv:
        raise click.UsageError('Provide either --signing-mnemonic or --signing-xprv, not both')
    if final_txn and no_finalize:
        raise click.UsageError('--final-txn cannot be used together with --no-finalize')

    signed_bytes = None
    final_tx_bytes = None
    final_tx_obj = None

    if signing_requested:
        netcode = 'XTN' if testnet else 'BTC'
        try:
            signing_node = derive_signing_node(
                mnemonic=signing_mnemonic,
                passphrase=signing_passphrase,
                xprv=signing_xprv,
                netcode=netcode,
                root_path=signing_root_path,
            )
        except SigningError as exc:
            raise click.ClickException(str(exc)) from exc

        psbt_obj = BasicPSBT()
        psbt_obj.parse(psbt)
        try:
            psbt_obj, final_tx_obj = sign_psbt(psbt_obj, signing_node, finalize=not no_finalize)
        except SigningError as exc:
            raise click.ClickException(str(exc)) from exc
        signed_bytes = psbt_obj.as_bytes()
        if final_tx_obj is not None:
            final_tx_bytes = final_tx_obj.serialize_with_witness()

    def _write_psbt(handle, payload):
        handle.write(b64encode(payload) if base64 else payload)

    if signing_requested:
        if signed_psbt:
            _write_psbt(out_psbt, psbt)
            _write_psbt(signed_psbt, signed_bytes)
        else:
            _write_psbt(out_psbt, signed_bytes)
    else:
        _write_psbt(out_psbt, psbt)

    if signing_requested and final_txn and final_tx_bytes is not None:
        final_txn.write(final_tx_bytes)

    if gif_path:
        _write_qr_gif(psbt, gif_path, qr_density, gif_delay, qr_size)

    print(f"\nFake PSBT would send {((num_ins*input_amount)/Decimal(1E8))} BTC to: ")
    print('\n'.join(" %.8f => %s %s" % (Decimal(amt)/Decimal(1E8),dest, ' (change back)' if chg else '')
                                                                for amt,dest,chg in outs))
    if fee:
        print(" %.8f => miners fee" % (Decimal(fee)/Decimal(1E8)))

    if signing_requested:
        if signed_psbt:
            print(f"\nUnsigned PSBT written to {out_psbt.name}")
            print(f"Signed PSBT written to {signed_psbt.name}")
        else:
            print(f"\nSigned PSBT written to {out_psbt.name}")
        if final_txn and final_tx_bytes is not None:
            print(f"Final transaction written to {final_txn.name}")
        elif final_tx_obj is not None:
            txid = final_tx_obj.calc_sha256(with_witness=True)
            if txid is not None:
                print(f"Final transaction txid: {txid:064x}")
        print()
    else:
        print("\nPSBT to be signed: " + out_psbt.name, end='\n\n')


if __name__ == '__main__':
    main()

# EOF
