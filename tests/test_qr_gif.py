"""Tests for UR2 QR frame encoding and animated GIF rendering."""

import re

import pytest

from psbt_faker.qr_gif import encode_frames, render_gif, _build_psbt_ur, DENSITY_FRAGMENTS
from psbt_faker.ur2 import bytewords as bw
from psbt_faker.ur2.cbor_lite import CBORDecoder

FRAME_RE = re.compile(r'^UR:CRYPTO-PSBT/\d+-\d+/[A-Z]+$')
SINGLE_RE = re.compile(r'^UR:CRYPTO-PSBT/[A-Z]+$')


def _sample_psbt():
    """A realistic PSBT byte string from the normal generator."""
    from psbt_faker.txn import fake_txn
    psbt, _outs = fake_txn(1, 2, segwit_in=True, outstyles=['p2wpkh'], change_outputs=[1])
    return psbt


def _decode_part_body(body):
    """Decode a bytewords-minimal frame body into its fountain Part fields."""
    part_cbor = bw.Bytewords.decode(bw.Bytewords_Style_minimal, body)
    dec = CBORDecoder(part_cbor)
    (arr_size, _off) = dec.decodeArraySize()
    assert arr_size == 5
    (seq_num, _off) = dec.decodeUnsigned()
    (seq_len, _off) = dec.decodeUnsigned()
    (message_len, _off) = dec.decodeUnsigned()
    (_checksum, _off) = dec.decodeUnsigned()
    (data, _off) = dec.decodeBytes()
    return seq_num, seq_len, message_len, data


def test_encode_frames_format():
    psbt = _sample_psbt()
    frames = encode_frames(psbt, max_fragment_len=30)
    assert len(frames) > 1
    for f in frames:
        assert FRAME_RE.match(f), f
    # seq numbers run 1..N with a consistent total.
    totals = {f.split('/')[1].split('-')[1] for f in frames}
    assert len(totals) == 1


def test_single_part_no_seq():
    tiny = b'psbt\xff00' + b'\x00' * 20
    frames = encode_frames(tiny, max_fragment_len=120)
    assert len(frames) == 1
    assert SINGLE_RE.match(frames[0]), frames[0]


def test_roundtrip_reconstructs_payload():
    psbt = _sample_psbt()
    payload = bytes(_build_psbt_ur(psbt).cbor)
    message_len = len(payload)

    frames = encode_frames(psbt, max_fragment_len=30)
    frags = []
    for f in frames:
        body = f.split('/')[2]
        seq_num, seq_len, mlen, data = _decode_part_body(body)
        assert mlen == message_len
        assert seq_len == len(frames)
        frags.append((seq_num, data))

    # Pure frames 1..N each carry one full fragment; concatenating in order
    # reconstructs the exact [type_id, psbt] CBOR payload.
    frags.sort(key=lambda x: x[0])
    assert [n for n, _ in frags] == list(range(1, len(frames) + 1))
    recon = b''.join(d for _, d in frags)[:message_len]
    assert recon == payload


def test_density_map_sane():
    assert DENSITY_FRAGMENTS['low'] < DENSITY_FRAGMENTS['medium'] < DENSITY_FRAGMENTS['high']
    # Higher density (more bytes/frame) => fewer frames for the same PSBT.
    psbt = _sample_psbt()
    n_low = len(encode_frames(psbt, max_fragment_len=DENSITY_FRAGMENTS['low']))
    n_high = len(encode_frames(psbt, max_fragment_len=DENSITY_FRAGMENTS['high']))
    assert n_low > n_high


def test_render_gif_writes_valid_file(tmp_path):
    pytest.importorskip('qrcode')
    pytest.importorskip('PIL')

    psbt = _sample_psbt()
    frames = encode_frames(psbt, max_fragment_len=30)
    out = tmp_path / 'out.gif'
    n = render_gif(frames, str(out), delay_ms=250)
    assert n == len(frames)
    assert out.exists()

    from PIL import Image
    im = Image.open(str(out))
    assert im.format == 'GIF'
    assert getattr(im, 'n_frames', 1) == len(frames)
    assert im.info.get('duration') == 250


def test_payload_matches_reference_urtypes():
    """Our UR2 payload must be byte-identical to Foundation Devices' urtypes —
    the exact construction SeedSigner/Krux/Coldcard decode against."""
    urtypes = pytest.importorskip('urtypes')

    psbt = _sample_psbt()
    reference_payload = bytes(urtypes.PSBT(psbt).to_cbor())
    assert bytes(_build_psbt_ur(psbt).cbor) == reference_payload


def test_frames_match_reference_urtypes():
    """Full frame strings must match the reference encoder byte-for-byte."""
    urtypes = pytest.importorskip('urtypes')
    from psbt_faker.ur2.ur_encoder import UREncoder

    psbt = _sample_psbt()
    ref_cbor = bytes(urtypes.PSBT(psbt).to_cbor())

    class _RefUR:
        type = "crypto-psbt"
        cbor = ref_cbor

    enc = UREncoder(_RefUR(), 30)
    n = enc.fountain_encoder.seq_len()
    reference_frames = [enc.next_part().upper() for _ in range(n)]

    assert encode_frames(psbt, max_fragment_len=30) == reference_frames
