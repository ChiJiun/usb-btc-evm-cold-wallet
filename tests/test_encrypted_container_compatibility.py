"""Files written before a dependency upgrade must stay readable after it.

A round trip inside one process cannot notice that the KDF, cipher or container
changed. These containers were written once and must never be regenerated to make
this test pass: a failure means existing USB vaults or policies became unreadable.
The mnemonic is the public BIP39 test vector and must never hold funds.
"""
import json
from pathlib import Path

import pytest
from embit import bip32, bip39

from usb_cold_wallet.policy import load_policy_snapshot
from usb_cold_wallet.vault import decrypt_mnemonic

FIXTURE = json.loads(
    (Path(__file__).parent / "fixtures" / "encrypted_containers_v1.json").read_text(encoding="utf-8"))
MNEMONIC = "abandon " * 11 + "about"
PHRASE = "public fixture passphrase"
NON_ASCII_PHRASE = "公開測試密碼 é fixture"
ROOT = bip32.HDKey.from_seed(bip39.mnemonic_to_seed(MNEMONIC))


@pytest.mark.parametrize(("suffix", "phrase"), [("", PHRASE), ("_non_ascii", NON_ASCII_PHRASE)])
def test_existing_vault_and_policy_remain_readable(suffix, phrase):
    assert decrypt_mnemonic(FIXTURE["vault" + suffix], phrase) == MNEMONIC
    snapshot = json.dumps(FIXTURE["policy" + suffix]).encode()
    # Stored, not default_profile(): changing the defaults must not break this test.
    assert load_policy_snapshot(snapshot, ROOT, phrase) == FIXTURE["policy_plaintext"]


def test_existing_vault_and_policy_still_reject_a_wrong_passphrase():
    with pytest.raises(ValueError, match="Incorrect passphrase"):
        decrypt_mnemonic(FIXTURE["vault"], PHRASE + "x")
    with pytest.raises(ValueError, match="Invalid, corrupted or mismatched policy"):
        load_policy_snapshot(json.dumps(FIXTURE["policy"]).encode(), ROOT, PHRASE + "x")
