"""Host-side checks for the QEMU signing harness; no guest is started here."""
from pathlib import Path

import pytest

from scripts import verify_guest_signing as harness

ROOT = Path(__file__).resolve().parents[1]


def _memory(rows, origin=0, cells=0x4000):
    memory = bytearray(b" \x07" * cells)
    for number, row in enumerate(rows):
        for column, char in enumerate(row):
            memory[2 * ((origin + number * 80 + column) % cells)] = ord(char)
    return bytes(memory)


@pytest.mark.parametrize("origin", [0, 0x4000 - 100])
def test_screen_text_joins_wrapped_prompt_and_stops_at_cursor(origin):
    prompt = "x" * 78 + "value in wei: "
    rows = ["=== menu ===", prompt[:80], prompt[80:] + "stale text"]
    cursor = (origin + 160 + len(prompt) - 80) % 0x4000
    text = harness.screen_text(_memory(rows, origin), origin, cursor)
    assert text == "\n=== menu ===\n" + prompt


def test_input_wrapped_exactly_at_a_space_is_still_recognized():
    typed = "type 'VERIFY FULL ADDRESS': ".rjust(73) + "VERIFY FULL ADDRESS"
    assert typed[79] == " "
    text = harness.screen_text(_memory([typed[:80], typed[80:]]), 0, len(typed))
    assert not text.endswith(typed) and harness.unwrapped(text).endswith(typed)
    # The menu prompt keeps its line break, so an unwrapped line never matches it.
    assert not harness.unwrapped("\nready > ").endswith(harness.MENU)


def test_menu_prompt_requires_an_empty_input_line():
    shown = harness.screen_text(_memory(["10) policy", "> 7"]), 0, 82)
    typed = harness.screen_text(_memory(["10) policy", "> 7"]), 0, 83)
    assert shown.endswith(harness.MENU) and not typed.endswith(harness.MENU)


def test_every_typed_character_has_one_keyboard_mapping():
    assert harness.qcodes("D") == ["shift", "d"]
    for char in harness.PASSPHRASE + harness.EVM_TO + harness.BTC_TO + harness.PAYEE + "SEPOLIA 0123456789":
        assert harness.qcodes(char)
    with pytest.raises(RuntimeError, match="no key"):
        harness.qcodes("$")


def test_live_usb_gate_signs_in_the_guest_before_publishing():
    workflow = (ROOT / ".github/workflows/live-usb-build.yml").read_text(encoding="utf-8")
    publish = workflow.split("\n  verify-and-publish:\n", 1)[1]
    assert publish.index("sh scripts/verify_uefi_boot.sh") < publish.index(
        "scripts/verify_guest_signing.py") < publish.index("Package and verify exact image artifact")
