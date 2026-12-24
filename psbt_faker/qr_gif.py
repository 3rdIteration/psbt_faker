"""Render a PSBT as an animated GIF of UR2 fountain-coded QR frames.

The frame strings are byte-compatible with the animated-QR format used by
Coldcard, SeedSigner and Specter: ``UR:CRYPTO-PSBT/{n}-{N}/{bytewords}``.
Scanning any N of the looping frames reconstructs the original PSBT bytes.
"""

import click

from .ur2.ur_encoder import UREncoder
from .ur2.cbor_lite import CBOREncoder

# UR type name used in the ``ur:<type>/...`` prefix.
CRYPTO_PSBT_TYPE = "crypto-psbt"

# Bytes of fountain fragment payload carried per frame, by density.
DENSITY_FRAGMENTS = {"low": 10, "medium": 30, "high": 120}


def _build_psbt_ur(psbt_bytes):
    """Build the UR2 message for a PSBT.

    The fountain-encoded message is the raw PSBT serialized as a single CBOR
    byte-string (NOT wrapped in a ``[type_id, data]`` array). This matches what
    Foundation Devices' urtypes ``UR_PSBT(...).to_cbor()`` produces and is what
    Coldcard / SeedSigner / Krux expect; the type is conveyed by the
    ``ur:crypto-psbt/...`` prefix, not an embedded id.
    """
    enc = CBOREncoder()
    enc.encodeBytes(bytes(psbt_bytes))

    class _UR:
        type = CRYPTO_PSBT_TYPE
        cbor = bytes(enc.get_bytes())

    return _UR()


def encode_frames(psbt_bytes, max_fragment_len=30):
    """Encode PSBT bytes into a list of UR2 fountain frame strings.

    Returns exactly the pure data frames (seq 1..N); scanning any N of them
    reconstructs the message. Each string is uppercased to match the canonical
    Coldcard/SeedSigner/Specter form.
    """
    ur = _build_psbt_ur(psbt_bytes)
    encoder = UREncoder(ur, max_fragment_len)
    if encoder.is_single_part():
        return [encoder.next_part().upper()]
    count = encoder.fountain_encoder.seq_len()
    return [encoder.next_part().upper() for _ in range(count)]


def _render_qr_image(frame, box_size, border, ec_level):
    """Render a single frame string to a crisp grayscale PIL image."""
    import qrcode
    from qrcode.constants import (
        ERROR_CORRECT_L,
        ERROR_CORRECT_M,
        ERROR_CORRECT_Q,
        ERROR_CORRECT_H,
    )

    ec_map = {
        "L": ERROR_CORRECT_L,
        "M": ERROR_CORRECT_M,
        "Q": ERROR_CORRECT_Q,
        "H": ERROR_CORRECT_H,
    }
    if ec_level not in ec_map:
        raise click.ClickException(f"invalid QR error-correction level: {ec_level}")

    qr = qrcode.QRCode(error_correction=ec_map[ec_level], box_size=box_size, border=border)
    qr.add_data(frame)
    qr.make(fit=True)
    return qr.make_image(fill_color="black", back_color="white").convert("L")


def _require_qr_deps():
    try:
        import qrcode  # noqa: F401
        from PIL import Image  # noqa: F401
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise click.ClickException(
            "QR output requires 'qrcode' and 'Pillow'. "
            "Install with: pip install psbt_faker[qr]   (or: pip install qrcode Pillow)"
        ) from exc


def render_gif(frames, out_path, delay_ms=300, box_size=14, border=4, ec_level="M", target_size=None):
    """Render a list of QR frame strings to an animated GIF at ``out_path``.

    ``target_size``, when given, resizes each rendered frame to that square
    pixel dimension (NEAREST) so the on-screen QR is large enough for phone
    cameras to capture reliably.
    """
    _require_qr_deps()
    from PIL import Image

    images = []
    for frame in frames:
        img = _render_qr_image(frame, box_size=box_size, border=border, ec_level=ec_level)
        if target_size:
            img = img.resize((target_size, target_size), Image.NEAREST)
        images.append(img)

    if not images:
        raise click.ClickException("no QR frames to render")

    images[0].save(
        out_path,
        save_all=True,
        append_images=images[1:],
        duration=delay_ms,
        loop=0,
    )
    return len(images)


def psbt_to_gif(psbt_bytes, out_path, density="medium", delay_ms=300, target_size=None):
    """Convenience: encode PSBT bytes to UR2 frames and write an animated GIF."""
    if density not in DENSITY_FRAGMENTS:
        raise click.ClickException(f"invalid --qr-density value: {density}")
    max_fragment_len = DENSITY_FRAGMENTS[density]
    frames = encode_frames(psbt_bytes, max_fragment_len)
    return render_gif(frames, out_path, delay_ms=delay_ms, target_size=target_size)


def render_qr_png(text, out_path, box_size=14, border=4, ec_level="M", target_size=None):
    """Render a single text string (e.g. a BIP39 mnemonic) to a static QR PNG."""
    _require_qr_deps()
    from PIL import Image

    img = _render_qr_image(text, box_size=box_size, border=border, ec_level=ec_level)
    if target_size:
        img = img.resize((target_size, target_size), Image.NEAREST)
    img.save(out_path)
