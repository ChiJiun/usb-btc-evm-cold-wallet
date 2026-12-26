"""Bound untrusted PSBT v0 bytes before embit allocates by their claimed counts.

Shared by the offline signer and the watch-only Companion: no keys, no signing.
Every PSBT from a file, QR or network must enter embit through parse_psbt_v0().
"""
from __future__ import annotations

from io import BytesIO

from embit import psbt, transaction

MAX_INPUTS = 20
MAX_OUTPUTS = 2
MAX_PSBT_BYTES = 200_000
_PSBT_MAGIC = b"psbt\xff"
_GLOBAL_V2_KEYS = {b"\x02", b"\x03", b"\x04", b"\x05", b"\x06"}
_INPUT_V2_KEYS = {b"\x0e", b"\x0f", b"\x10", b"\x11", b"\x12"}
_OUTPUT_V2_KEYS = {b"\x03", b"\x04"}
# embit 0.8.0 builds a list from the leaf count claimed inside these fields
# before noticing the data is missing. BIP84 P2WPKH never uses them.
_INPUT_TAPROOT_DERIVATION = 0x16
_OUTPUT_TAPROOT_DERIVATION = 0x07


def _read_exact(stream: BytesIO, size: int) -> bytes:
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("Truncated PSBT")
    return data


def _read_compact_size(stream: BytesIO) -> int:
    prefix = _read_exact(stream, 1)[0]
    if prefix < 0xFD:
        return prefix
    width = {0xFD: 2, 0xFE: 4, 0xFF: 8}[prefix]
    value = int.from_bytes(_read_exact(stream, width), "little")
    if ((prefix == 0xFD and value < 0xFD)
            or (prefix == 0xFE and value <= 0xFFFF)
            or (prefix == 0xFF and value <= 0xFFFFFFFF)):
        raise ValueError("Non-canonical CompactSize")
    return value


def _read_raw_map(stream: BytesIO, forbidden_keys: set[bytes], context: str,
                  taproot_type: int | None = None) -> dict[bytes, bytes]:
    """Read one raw PSBT map while enforcing exact-key uniqueness and v0-only fields."""
    entries = {}
    while True:
        key_len = _read_compact_size(stream)
        if key_len == 0:
            return entries
        if key_len > MAX_PSBT_BYTES:
            raise ValueError("PSBT key exceeds size limit")
        key = _read_exact(stream, key_len)
        if key in entries:
            raise ValueError(f"Duplicate {context} PSBT key")
        if key in forbidden_keys:
            raise ValueError(f"PSBTv2-only {context} field is forbidden in PSBT v0")
        if key[0] == taproot_type:
            raise ValueError(f"Taproot {context} derivation is unsupported")
        value_len = _read_compact_size(stream)
        if value_len > MAX_PSBT_BYTES:
            raise ValueError("PSBT value exceeds size limit")
        entries[key] = _read_exact(stream, value_len)


def _preflight_unsigned_tx_counts(unsigned_tx: bytes) -> tuple[int, int]:
    """Bound v0 transaction scope counts before allocating an embit Transaction.

    Parse only the fixed-width inputs and canonical CompactSize lengths needed
    to locate the output count. A PSBTv0 global unsigned transaction must have
    empty input scriptSig, so skip no attacker-controlled scripts here.
    """
    stream = BytesIO(unsigned_tx)
    _read_exact(stream, 4)  # Transaction version.
    inputs = _read_compact_size(stream)
    if not 1 <= inputs <= MAX_INPUTS:
        raise ValueError("PSBT input count exceeds supported limit")
    for _ in range(inputs):
        _read_exact(stream, 36)  # prevout txid + output index.
        script_len = _read_compact_size(stream)
        if script_len:
            raise ValueError("PSBT unsigned transaction must have empty scriptSig")
        _read_exact(stream, 4)  # sequence.
    outputs = _read_compact_size(stream)
    if not 1 <= outputs <= MAX_OUTPUTS:
        raise ValueError("PSBT output count exceeds supported limit")
    return inputs, outputs


def _require_exact_previous_tx(value: bytes) -> None:
    """Make embit consume exactly this PSBT_IN_NON_WITNESS_UTXO value.

    embit 0.8.0 ignores the declared length of this one field and parses the
    transaction straight from the PSBT stream. Extra or missing bytes would shift
    every later field boundary and hide fields from the raw map checks.
    """
    try:
        exact = transaction.Transaction.parse(value).serialize() == value
    except Exception as exc:
        raise ValueError("Malformed previous transaction") from exc
    if not exact:
        raise ValueError("Non-canonical previous transaction")


def validate_raw_psbt(raw: bytes) -> bytes | None:
    """Check BIP174 v0 invariants before embit can normalize or merge PSBT fields."""
    if type(raw) is not bytes or len(raw) > MAX_PSBT_BYTES:
        raise ValueError("PSBT exceeds size limit")
    stream = BytesIO(raw)
    if _read_exact(stream, len(_PSBT_MAGIC)) != _PSBT_MAGIC:
        raise ValueError("Invalid PSBT magic")

    global_map = _read_raw_map(stream, _GLOBAL_V2_KEYS, "global")
    unsigned_tx = global_map.get(b"\x00")

    # A genuine PSBTv2 has no global unsigned transaction. The normal parser
    # will reject it via the explicit version gate; v2 transaction-construction
    # fields are rejected above even when a malicious payload omits version=2.
    if unsigned_tx is None:
        return None
    if len(unsigned_tx) > MAX_PSBT_BYTES:
        raise ValueError("PSBT global unsigned transaction exceeds size limit")
    expected_inputs, expected_outputs = _preflight_unsigned_tx_counts(unsigned_tx)
    try:
        raw_tx = transaction.Transaction.parse(unsigned_tx)
    except Exception as exc:
        raise ValueError("Malformed global unsigned transaction") from exc
    if raw_tx.serialize() != unsigned_tx:
        raise ValueError("Non-canonical global unsigned transaction")
    # Fail closed if the library interpreted different scope counts from
    # the canonical raw CompactSize preflight (e.g. witness marker ambiguity).
    if len(raw_tx.vin) != expected_inputs or len(raw_tx.vout) != expected_outputs:
        raise ValueError("PSBT unsigned transaction count mismatch")
    if any(vin.script_sig.data or vin.witness.items for vin in raw_tx.vin):
        raise ValueError("PSBT unsigned transaction must have empty scriptSig and witness")

    # embit 0.8.0 also understands PSBTv2 per-input/per-output transaction
    # fields when parsing a v0 PSBT. Those fields can otherwise overwrite the
    # transaction reconstructed from the v0 global unsigned transaction.
    for idx in range(len(raw_tx.vin)):
        entries = _read_raw_map(stream, _INPUT_V2_KEYS, f"input {idx}", _INPUT_TAPROOT_DERIVATION)
        if b"\x00" in entries:
            _require_exact_previous_tx(entries[b"\x00"])
    for idx in range(len(raw_tx.vout)):
        _read_raw_map(stream, _OUTPUT_V2_KEYS, f"output {idx}", _OUTPUT_TAPROOT_DERIVATION)
    if stream.read(1):
        raise ValueError("Trailing bytes after PSBT")
    return unsigned_tx


def parse_psbt_v0(raw: bytes) -> psbt.PSBT:
    """Parse untrusted PSBT v0 bytes only after their claimed sizes are bounded."""
    unsigned_tx = validate_raw_psbt(raw)
    if unsigned_tx is None:
        raise ValueError("Only PSBT v0 is supported")
    parsed = psbt.PSBT.parse(raw)
    if parsed.tx.serialize() != unsigned_tx:
        raise ValueError("Parsed transaction differs from PSBT v0 global unsigned transaction")
    return parsed
