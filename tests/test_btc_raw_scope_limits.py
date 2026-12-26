"""PSBTv0 counts are bounded before embit transaction and PSBT allocation."""
from __future__ import annotations

import ast
import base64
from pathlib import Path
from unittest.mock import patch

import pytest
from embit import psbt, script, transaction

from usb_cold_wallet.btc import _read_psbt
from usb_cold_wallet.psbt_framing import parse_psbt_v0, validate_raw_psbt


def _compact_size(value: int) -> bytes:
    if value < 0xFD:
        return bytes([value])
    if value <= 0xFFFF:
        return b"\xfd" + value.to_bytes(2, "little")
    return b"\xfe" + value.to_bytes(4, "little")


def _unsigned_tx(input_count: int, output_count: int) -> bytes:
    return transaction.Transaction(
        vin=[transaction.TransactionInput(bytes([i]) * 32, 0)
             for i in range(input_count)],
        vout=[transaction.TransactionOutput(1000, script.Script(b"\x51"))
              for _ in range(output_count)],
    ).serialize()


def _raw_psbt(unsigned_tx: bytes, inputs: int = 0, outputs: int = 0) -> bytes:
    # A PSBTv0's unsigned tx is a single global-map entry (key 0x00).
    # Each input/output scope map is terminated by an empty key.
    return (b"psbt\xff" + b"\x01\x00" + _compact_size(len(unsigned_tx))
            + unsigned_tx + b"\x00" + b"\x00" * (inputs + outputs))


@pytest.mark.parametrize(
    "input_count,output_count,reason",
    [
        (0, 1, "input count"),
        (21, 1, "input count"),
        (1, 0, "output count"),
        (1, 3, "output count"),
        (21, 3, "input count"),
    ],
)
def test_unsupported_unsigned_counts_fail_before_any_embit_transaction_parse(
    input_count: int, output_count: int, reason: str,
) -> None:
    unsigned = _unsigned_tx(input_count, output_count)
    # Intentionally omit all PSBT scope maps. The size guard must fire
    # before either embit parser or the scope walk is entered.
    raw = _raw_psbt(unsigned)
    with patch.object(transaction.Transaction, "parse",
                      side_effect=AssertionError("embit transaction parser was called")):
        with pytest.raises(ValueError, match=reason):
            validate_raw_psbt(raw)


@pytest.mark.parametrize("input_count,output_count", [(1, 1), (20, 2)])
def test_supported_boundary_scope_maps_are_accepted(
    input_count: int, output_count: int,
) -> None:
    unsigned = _unsigned_tx(input_count, output_count)
    raw = _raw_psbt(unsigned, input_count, output_count)
    assert validate_raw_psbt(raw) == unsigned
    parsed = _read_psbt(base64.b64encode(raw).decode("ascii"))
    assert len(parsed.inputs) == input_count
    assert len(parsed.outputs) == output_count


@pytest.mark.parametrize("input_count,output_count", [(1, 1), (20, 2)])
def test_supported_counts_still_require_complete_scope_maps(
    input_count: int, output_count: int,
) -> None:
    raw = _raw_psbt(_unsigned_tx(input_count, output_count))
    with pytest.raises(ValueError, match="Truncated PSBT"):
        validate_raw_psbt(raw)


def test_noncanonical_unsigned_input_count_rejected_before_embit() -> None:
    unsigned = _unsigned_tx(1, 1)
    # Replace the 0x01 input-count at byte 4 by noncanonical 0xfd 0x01 0x00.
    mutated = unsigned[:4] + b"\xfd\x01\x00" + unsigned[5:]
    with patch.object(transaction.Transaction, "parse",
                      side_effect=AssertionError("embit transaction parser was called")):
        with pytest.raises(ValueError, match="Non-canonical CompactSize"):
            validate_raw_psbt(_raw_psbt(mutated))


def test_raw_validation_enforces_size_without_parent_wrapper() -> None:
    with pytest.raises(ValueError, match="size limit"):
        validate_raw_psbt(b"psbt\xff" + b"x" * 200_000)


@pytest.mark.parametrize("scope,key_type", [("input", 0x16), ("output", 0x07)])
def test_taproot_leaf_count_is_rejected_before_embit_allocates(scope, key_type) -> None:
    # 32-byte x-only key, then a value claiming 2**32 - 1 leaf hashes.
    entry = b"\x21" + bytes([key_type]) + b"\x02" * 32 + b"\x05\xfe\xff\xff\xff\xff"
    base = _raw_psbt(_unsigned_tx(1, 1))
    raw = base + (entry + b"\x00\x00" if scope == "input" else b"\x00" + entry + b"\x00")
    with patch.object(psbt.PSBT, "read_from") as parse:
        with pytest.raises(ValueError, match="Malformed or unsupported"):
            _read_psbt(base64.b64encode(raw).decode("ascii"))
    parse.assert_not_called()
    with pytest.raises(ValueError, match="Taproot"):
        validate_raw_psbt(raw)


def _previous_tx(*, segwit: bool = False) -> bytes:
    tx = transaction.Transaction.parse(_unsigned_tx(1, 1))
    if segwit:
        tx.vin[0].witness = script.Witness([b"\x01" * 71, b"\x02" * 33])
    return tx.serialize()


def _psbt_with_previous_tx(value: bytes) -> bytes:
    return (_raw_psbt(_unsigned_tx(1, 1)) + b"\x01\x00" + _compact_size(len(value)) + value
            + b"\x00\x00")


@pytest.mark.parametrize("segwit", [False, True])
def test_exact_previous_tx_is_accepted(segwit) -> None:
    value = _previous_tx(segwit=segwit)
    parsed = parse_psbt_v0(_psbt_with_previous_tx(value))
    assert parsed.inputs[0].non_witness_utxo.serialize() == value


@pytest.mark.parametrize("change", [
    # A taproot field claiming 300 leaves, hidden inside the declared length.
    lambda tx: tx + b"\x21\x16" + b"\x02" * 32 + b"\x03\xfd\x2c\x01",
    lambda tx: tx + b"\x00",
    lambda tx: tx[:-4],  # embit would take the locktime from the next fields
    lambda tx: tx[:4] + b"\xfd\x01\x00" + tx[5:],  # non-canonical input count
    lambda tx: b"",
], ids=["hidden-taproot", "one-extra-byte", "no-locktime", "noncanonical-count", "empty"])
def test_previous_tx_must_fill_its_declared_length_before_embit(change) -> None:
    raw = _psbt_with_previous_tx(change(_previous_tx()))
    with patch.object(psbt.PSBT, "read_from") as parse:
        with pytest.raises(ValueError, match="previous transaction"):
            parse_psbt_v0(raw)
        with pytest.raises(ValueError, match="Malformed or unsupported"):
            _read_psbt(base64.b64encode(raw).decode("ascii"))
    parse.assert_not_called()


def test_psbt_framing_is_the_only_way_into_the_embit_psbt_parser() -> None:
    package = Path(__file__).resolve().parents[1] / "src" / "usb_cold_wallet"
    parsers = {"parse", "read_from", "from_string", "from_base64"}
    found = set()
    for path in package.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (isinstance(node, ast.Attribute) and node.attr in parsers
                    and ast.unparse(node.value).split(".")[-1].startswith("PSBT")):
                found.add(path.name)
    assert found == {"psbt_framing.py"}


_ENTRY = b"\x02\xfc\x01\x01\x00"  # one harmless proprietary field


def _scopes(inputs: bytes = b"", outputs: bytes = b"", tail: bytes = b"") -> bytes:
    return _raw_psbt(_unsigned_tx(1, 1)) + inputs + b"\x00" + outputs + b"\x00" + tail


def _unsigned_with_script_sig() -> bytes:
    tx = transaction.Transaction.parse(_unsigned_tx(1, 1))
    tx.vin[0].script_sig = script.Script(b"\x51")
    return tx.serialize()


@pytest.mark.parametrize("raw,reason", [
    (b"psbt\xff\x00", "Only PSBT v0"),
    (_scopes(inputs=b"\x01\x0e\x01\x00"), "PSBTv2-only input 0"),
    (_scopes(outputs=b"\x01\x03\x01\x00"), "PSBTv2-only output 0"),
    (_scopes(inputs=_ENTRY * 2), "Duplicate input 0"),
    (_scopes(outputs=_ENTRY * 2), "Duplicate output 0"),
    (_scopes(tail=b"\x00"), "Trailing bytes"),
    (_raw_psbt(_unsigned_with_script_sig(), 1, 1), "empty scriptSig"),
    # Same length as its canonical form, but not the same bytes.
    (_psbt_with_previous_tx(_previous_tx()[:4] + b"\xfd\x01\x00" + _previous_tx()[5:-2]),
     "Non-canonical previous transaction"),
])
def test_each_framing_rule_rejects_for_its_own_reason_before_embit(raw, reason) -> None:
    with patch.object(psbt.PSBT, "read_from") as parse:
        with pytest.raises(ValueError, match=reason):
            parse_psbt_v0(raw)
    parse.assert_not_called()
    parse_psbt_v0(_scopes(inputs=_ENTRY, outputs=_ENTRY))  # the fixture itself is valid


def test_transaction_seen_by_embit_must_match_the_checked_bytes() -> None:
    other = psbt.PSBT(transaction.Transaction.parse(_unsigned_tx(2, 1)))
    with patch.object(psbt.PSBT, "parse", return_value=other):
        with pytest.raises(ValueError, match="differs from PSBT v0"):
            parse_psbt_v0(_scopes())
