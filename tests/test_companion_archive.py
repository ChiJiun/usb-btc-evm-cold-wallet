"""Prevent archive guard from accepting arbitrary bundled cold modules."""
from pathlib import Path

import pytest

from scripts.check_windows_companion_archive import ALLOW, DENY, examine_listing

PUBLIC = "\n".join([
    "'usb_cold_wallet'",
    "'usb_cold_wallet.companion_core'",
    "'usb_cold_wallet.companion_btc'",
    "'usb_cold_wallet.companion_web'",
    "'usb_cold_wallet.companion_portable'",
    "'usb_cold_wallet.companion_envelope'",
    "'usb_cold_wallet.psbt_framing'",
    "'usb_cold_wallet.companion_static.index.html'",
    "'usb_cold_wallet.companion_static.companion.css'",
    "'usb_cold_wallet.companion_static.companion.js'",
])


def test_only_online_modules_are_allowed():
    assert "usb_cold_wallet.companion_core" in examine_listing(PUBLIC)


@pytest.mark.parametrize("forbidden", [
    "vault", "keys", "btc", "evm", "recovery", "cli", "gui", "policy",
    "review", "signer_session", "exchange", "qr_workflow", "keystone_public",
])
def test_offline_module_exposure_fails_closed(forbidden):
    with pytest.raises(AssertionError, match="Offline or unknown"):
        examine_listing(PUBLIC + "\n" + repr("usb_cold_wallet." + forbidden))


def test_unknown_local_package_module_is_forbidden():
    with pytest.raises(AssertionError, match="Offline or unknown"):
        examine_listing(PUBLIC + "\n'usb_cold_wallet.unreviewed_feature'")


def test_missing_required_public_module_is_error():
    with pytest.raises(AssertionError, match="Missing watch-only"):
        examine_listing(PUBLIC.replace("'usb_cold_wallet.companion_btc'", ""))


@pytest.mark.parametrize("unapproved", [
    "companion_static.extra.js", "companion_static.secret.py",
    "companion_static.recovery.json", "companion_static.index.hta",
])
def test_frontend_asset_allowlist_is_exact(unapproved):
    with pytest.raises(AssertionError, match="Offline or unknown"):
        examine_listing(PUBLIC + "\n" + repr("usb_cold_wallet." + unapproved))


def test_every_module_is_explicitly_allowed_or_denied() -> None:
    package = Path(__file__).resolve().parents[1] / "src" / "usb_cold_wallet"
    modules = {path.stem for path in package.glob("*.py")} - {"__init__"}
    allowed = {name.removeprefix("usb_cold_wallet.") for name in ALLOW
               if ".companion_static." not in name} - {"usb_cold_wallet"}
    assert modules == allowed | DENY and not allowed & DENY
