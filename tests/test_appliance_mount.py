"""Fail-closed checks for removable transaction transport and appliance routing."""
import json
from pathlib import PurePosixPath
from types import SimpleNamespace

import pytest

from usb_cold_wallet import appliance
from usb_cold_wallet.exchange import read_envelope
from usb_cold_wallet.vault import encrypt_mnemonic, save_vault


SAFE = {"rw", "nodev", "noexec", "nosuid", "sync", "fmask=0177", "dmask=0077"}


def _identity(monkeypatch, device="/dev/sdb1"):
    monkeypatch.setattr(appliance, "_bounded_transfer_device", lambda: device)
    return device


def _identity_files(
    monkeypatch,
    tmp_path,
    boot_parent="sda",
    vault_device="/dev/sda2",
    transfer_device=None,
):
    boot_file = tmp_path / "boot-parent"
    vault_file = tmp_path / "vault-device"
    transfer_file = tmp_path / "transfer-device"
    boot_file.write_text(boot_parent + "\n", encoding="utf-8")
    vault_file.write_text(vault_device + "\n", encoding="utf-8")
    if transfer_device is not None:
        transfer_file.write_text(transfer_device + "\n", encoding="ascii")
    monkeypatch.setattr(appliance, "BOOT_PARENT_FILE", boot_file)
    monkeypatch.setattr(appliance, "VAULT_DEVICE_FILE", vault_file)
    monkeypatch.setattr(appliance, "TRANSFER_DEVICE_FILE", transfer_file)


def test_transfer_mount_refuses_lockdown_before_scanning_or_mounting(monkeypatch, tmp_path):
    lockdown = tmp_path / "lockdown"
    lockdown.touch()
    monkeypatch.setattr(appliance, "LOCKDOWN", lockdown)
    monkeypatch.setattr(
        appliance, "_bounded_transfer_device",
        lambda: (_ for _ in ()).throw(AssertionError("No device discovery during lockdown")),
    )
    assert appliance.mount_transfer() is False


def test_transfer_mount_rejects_ambiguous_or_missing_label(monkeypatch, tmp_path):
    monkeypatch.setattr(appliance, "TRANSFER", tmp_path)
    monkeypatch.setattr(appliance, "_bounded_transfer_device", lambda: None)
    assert appliance.mount_transfer() is False


def test_unique_transfer_device_rejects_duplicate_label(monkeypatch):
    monkeypatch.setattr(appliance, "_transfer_candidates", lambda: ["/dev/sdb1", "/dev/sdc1"])
    assert appliance._unique_transfer_device() is None


def test_unique_transfer_device_same_parent_requires_exact_boot_verified_partition(monkeypatch, tmp_path):
    monkeypatch.setattr(appliance, "_transfer_candidates", lambda: ["/dev/sda3"])
    monkeypatch.setattr(appliance, "_block_parent", lambda _device: "sda")

    _identity_files(monkeypatch, tmp_path)
    assert appliance._unique_transfer_device() is None

    _identity_files(monkeypatch, tmp_path, transfer_device="/dev/sda3")
    assert appliance._unique_transfer_device() == "/dev/sda3"

    _identity_files(monkeypatch, tmp_path, transfer_device="/dev/sda4")
    assert appliance._unique_transfer_device() is None


def test_unique_transfer_device_rejects_non_vfat(monkeypatch, tmp_path):
    _identity_files(monkeypatch, tmp_path)
    monkeypatch.setattr(appliance, "_transfer_candidates", lambda: [])
    assert appliance._unique_transfer_device() is None


def test_unique_transfer_device_accepts_separate_vfat_usb(monkeypatch, tmp_path):
    _identity_files(monkeypatch, tmp_path)
    monkeypatch.setattr(appliance, "_transfer_candidates", lambda: ["/dev/sdb1"])
    monkeypatch.setattr(appliance, "_block_parent", lambda _device: "sdb")
    assert appliance._unique_transfer_device() == "/dev/sdb1"


def test_fat_label_detection_checks_signature_and_exact_name(tmp_path):
    volume = tmp_path / "usb-fake-fat"
    sector = bytearray(512)
    sector[11:13] = b"\x00\x02"
    sector[71:82] = b"TX_TRANSFER"
    sector[82:90] = b"FAT32   "
    sector[510:512] = b"\x55\xaa"
    volume.write_bytes(sector)
    assert appliance._fat_label(volume) == "TX_TRANSFER"
    sector[510:512] = b"\x00\x00"
    volume.write_bytes(sector)
    assert appliance._fat_label(volume) is None
    sector[510:512] = b"\x55\xaa"
    sector[71:82] = b"NEVER_TRUST"
    volume.write_bytes(sector)
    assert appliance._fat_label(volume) == "NEVER_TRUST"


def test_sysfs_transfer_search_requires_usb_ancestry_and_sd_partition(monkeypatch, tmp_path):
    sys_block = tmp_path / "sys"
    dev_root = tmp_path / "dev"
    sys_block.mkdir()
    dev_root.mkdir()
    for name, usb in (
        ("sda1", True), ("sdb1", True), ("sdc1", False), ("nvme0n1p1", True),
    ):
        ancestry = (
            "usb1/1-1/1-1:1.0" if usb else "ata1/host0"
        )
        entry = tmp_path / "devices" / ancestry / "block" / name
        entry.mkdir(parents=True)
        (sys_block / name).symlink_to(entry, target_is_directory=True)
        (entry / "partition").write_text("1\n", encoding="ascii")
        sector = bytearray(512)
        sector[11:13] = b"\x00\x02"
        sector[71:82] = b"TX_TRANSFER"
        sector[82:90] = b"FAT32   "
        sector[510:512] = b"\x55\xaa"
        (dev_root / name).write_bytes(sector)
    monkeypatch.setattr(appliance, "SYS_BLOCK", sys_block)
    monkeypatch.setattr(appliance, "DEV_ROOT", dev_root)
    assert sorted(appliance._transfer_candidates()) == [
        str(dev_root / "sda1"), str(dev_root / "sdb1")
    ]
    assert appliance._usb_mass_storage(sys_block / "sda1") is True
    assert appliance._usb_mass_storage(sys_block / "sdc1") is False



def test_transfer_mount_rejects_wrong_existing_source(monkeypatch, tmp_path):
    monkeypatch.setattr(appliance, "TRANSFER", tmp_path)
    _identity(monkeypatch, "/dev/sdb1")
    monkeypatch.setattr(
        appliance,
        "_mount_info",
        lambda path: ("/dev/sdc1", "vfat", SAFE),
    )
    assert appliance.mount_transfer() is False


def test_transfer_mount_rejects_unsafe_existing_mount(monkeypatch, tmp_path):
    monkeypatch.setattr(appliance, "TRANSFER", tmp_path)
    device = _identity(monkeypatch)
    monkeypatch.setattr(appliance, "_mount_info", lambda path: (device, "vfat", {"rw", "nodev"}))
    assert appliance.mount_transfer() is False


def test_transfer_mount_rejects_nonfat_existing_mount(monkeypatch, tmp_path):
    monkeypatch.setattr(appliance, "TRANSFER", tmp_path)
    device = _identity(monkeypatch)
    monkeypatch.setattr(appliance, "_mount_info", lambda path: (device, "ext4", SAFE))
    assert appliance.mount_transfer() is False


def test_transfer_mount_rejects_insecure_fat_access_masks(monkeypatch, tmp_path):
    monkeypatch.setattr(appliance, "TRANSFER", tmp_path)
    device = _identity(monkeypatch)
    for missing in ("fmask=0177", "dmask=0077"):
        monkeypatch.setattr(appliance, "_mount_info", lambda _path, missing=missing: (device, "vfat", SAFE - {missing}))
        assert appliance.mount_transfer() is False


def test_transfer_mount_accepts_expected_source_and_flags(monkeypatch, tmp_path):
    monkeypatch.setattr(appliance, "TRANSFER", tmp_path)
    device = _identity(monkeypatch)
    monkeypatch.setattr(appliance, "_mount_info", lambda path: (device, "vfat", SAFE))
    assert appliance.mount_transfer() is True


def test_transfer_mount_checks_new_mount_source_and_flags(monkeypatch, tmp_path):
    monkeypatch.setattr(appliance, "TRANSFER", tmp_path)
    device = _identity(monkeypatch)
    states = iter([None, (device, "vfat", SAFE)])
    monkeypatch.setattr(appliance, "_mount_info", lambda path: next(states))
    calls = []
    monkeypatch.setattr(
        appliance, "_run_media_command", lambda args: calls.append(args) or True,
    )
    assert appliance.mount_transfer() is True
    assert calls[0][5] == device
    assert calls[0][-1] == str(tmp_path)
    assert "-L" not in calls[0]


def test_file_selector_rejects_zero_and_negative_indices(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(appliance, "TRANSFER", tmp_path)
    (tmp_path / "a.psbt").write_text("test")
    monkeypatch.setattr(appliance, "mount_transfer", lambda: True)
    for index in ("0", "-1", "2"):
        monkeypatch.setattr("builtins.input", lambda prompt, value=index: value)
        assert appliance._select_file(".psbt") is None
    assert capsys.readouterr().out.count("Invalid selection.") == 3


def test_evm_json_always_routes_to_request_without_pre_read(monkeypatch, tmp_path):
    request = tmp_path / "evm-request.json"
    request.write_text("untrusted bytes are not inspected by appliance", encoding="utf-8")
    monkeypatch.setattr(appliance, "_select_file", lambda suffix: request)
    answers = iter(["0x000000000000000000000000000000000000dEaD", "1000", "a" * 64])
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    calls = []
    monkeypatch.setattr(appliance, "_run_cli", lambda args: calls.append(args))
    monkeypatch.setattr(appliance, "TRANSFER", tmp_path)

    appliance._sign_evm()

    assert calls
    assert calls[0][0:2] == ["sign-evm", "--request"]
    assert str(request) in calls[0]


def test_btc_json_routes_to_request_without_pre_read(monkeypatch, tmp_path):
    request = tmp_path / "btc-request.json"
    request.write_text("untrusted bytes are not inspected by appliance", encoding="utf-8")
    monkeypatch.setattr(appliance, "_select_file", lambda suffix: request)
    answers = iter(["tb1qexample", "50000", "2000", "0", "b" * 64])
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    calls = []
    monkeypatch.setattr(appliance, "_run_cli", lambda args: calls.append(args))
    monkeypatch.setattr(appliance, "TRANSFER", tmp_path)

    appliance._sign_btc()

    assert calls
    assert calls[0][0:2] == ["sign-btc", "--request"]
    assert str(request) in calls[0]


def test_signed_request_requires_independent_policy_digest(monkeypatch, tmp_path):
    request = tmp_path / "evil.json"
    request.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(appliance, "_select_file", lambda _suffix: request)
    answers = iter(["0x000000000000000000000000000000000000dEaD", "1000", "bad"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))
    monkeypatch.setattr(appliance, "TRANSFER", tmp_path)
    monkeypatch.setattr(appliance, "_run_cli",
                        lambda _args: (_ for _ in ()).throw(AssertionError("must not sign")))
    appliance._sign_evm()


def test_export_watch_only_requires_wallet_and_verified_transfer(monkeypatch, tmp_path):
    wallet = tmp_path / "wallet.vault"
    transfer = tmp_path / "transfer"
    transfer.mkdir()
    monkeypatch.setattr(appliance, "VAULT", wallet)
    monkeypatch.setattr(appliance, "TRANSFER", transfer)
    called = []
    monkeypatch.setattr(appliance, "_run_cli", lambda args: called.append(args))
    monkeypatch.setattr(appliance, "mount_transfer",
                        lambda: (_ for _ in ()).throw(AssertionError("no wallet: no mount")))
    appliance._export_watch_only()
    assert not called

    wallet.write_text("encrypted test fixture")
    monkeypatch.setattr(appliance, "mount_transfer", lambda: False)
    appliance._export_watch_only()
    assert not called

    monkeypatch.setattr(appliance, "mount_transfer", lambda: True)
    appliance._export_watch_only()
    assert called == [["export-watch-only", "--count", "5",
                       "--out", str(transfer / "watch-only.json")]]


def test_export_watch_only_is_blocked_by_lockdown(monkeypatch, tmp_path):
    wallet = tmp_path / "wallet.vault"
    wallet.write_text("encrypted test fixture")
    lockdown = tmp_path / "lockdown"
    lockdown.touch()
    monkeypatch.setattr(appliance, "VAULT", wallet)
    monkeypatch.setattr(appliance, "LOCKDOWN", lockdown)
    monkeypatch.setattr(appliance, "_bounded_transfer_device",
                        lambda: (_ for _ in ()).throw(AssertionError("no discovery in lockdown")))
    monkeypatch.setattr(appliance.subprocess, "run",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not export")))
    appliance._export_watch_only()


def test_export_watch_only_cli_end_to_end_is_public_and_create_only(tmp_path, monkeypatch, capsys):
    """Real vault -> CLI -> envelope; an existing transfer file is never overwritten."""
    from usb_cold_wallet import cli  # needs fcntl: Linux only
    mnemonic, password = "abandon " * 11 + "about", "public-test-vector-password"
    vault, target = tmp_path / "test.vault", tmp_path / "watch-only.json"
    save_vault(vault, encrypt_mnemonic(mnemonic, password))
    monkeypatch.delenv("USB_WALLET_APPLIANCE", raising=False)
    monkeypatch.setattr(cli.getpass, "getpass",
                        lambda prompt: password if prompt.startswith("Vault") else "")
    args = ["--vault", str(vault), "export-watch-only", "--count", "5", "--out", str(target)]

    monkeypatch.setattr("builtins.input", lambda prompt: "no")
    assert cli.main(args) == 1
    assert not target.exists()

    monkeypatch.setattr("builtins.input", lambda prompt: "EXPORT PUBLIC WATCH ONLY")
    assert cli.main(args) == 0
    payload = read_envelope(target, "watch-only")["payload"]
    exported = target.read_bytes()
    text = json.dumps(payload)
    assert "tpub" in text
    assert "tprv" not in text and "abandon" not in text and password not in text
    console = "".join(capsys.readouterr())
    assert "tpub" in console and "abandon" not in console and password not in console

    assert cli.main(args) == 1
    assert target.read_bytes() == exported


def test_menu_media_errors_cancel_instead_of_crashing(monkeypatch, tmp_path, capsys):
    """A USB pulled mid-operation raises OSError; the menu must refuse and survive."""
    wallet = tmp_path / "wallet.vault"
    wallet.write_text("encrypted test fixture")
    monkeypatch.setattr(appliance, "VAULT", wallet)
    monkeypatch.setattr(appliance, "TRANSFER", tmp_path / "vanished")
    monkeypatch.setattr(appliance, "_run_cli",
                        lambda args: (_ for _ in ()).throw(AssertionError("must not run")))

    def broken_mount():
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(appliance, "mount_transfer", broken_mount)
    appliance._export_watch_only()
    assert appliance._select_file(".json") is None
    assert "public export cancelled" in capsys.readouterr().out

    # Mounted, then removed before the directory listing.
    monkeypatch.setattr(appliance, "mount_transfer", lambda: True)
    assert appliance._select_file(".json") is None
    assert "could not be read" in capsys.readouterr().out


def test_policy_anchor_reminder_is_shown_before_the_screen_is_cleared(monkeypatch, tmp_path, capsys):
    wallet = tmp_path / "wallet.vault"
    wallet.write_text("encrypted test fixture")
    monkeypatch.setattr(appliance, "VAULT", wallet)
    seen = []
    monkeypatch.setattr(appliance, "_run_cli", lambda _args: seen.append(capsys.readouterr().out))
    appliance._initialize_policy()
    assert "copy the final POLICY SHA256" in seen[0] and capsys.readouterr().out == ""


def test_initialize_policy_never_overwrites_existing_policy(monkeypatch, tmp_path):
    wallet = tmp_path / "wallet.vault"
    wallet.write_text("encrypted test fixture")
    monkeypatch.setattr(appliance, "VAULT", wallet)
    called = []
    monkeypatch.setattr(appliance, "_run_cli", lambda args: called.append(args))
    appliance._initialize_policy()
    assert called == [["policy", "--file", str(wallet) + ".policy", "--action", "init"]]
    policy = tmp_path / "wallet.vault.policy"
    policy.write_text("existing encrypted test fixture")
    called.clear()
    appliance._initialize_policy()
    assert not called


def test_file_selector_offers_requests_from_both_folders_only(monkeypatch, tmp_path, capsys):
    folder = tmp_path / "TRANSACTIONS"
    folder.mkdir()
    for path in (tmp_path / "a.json", folder / "b.json", tmp_path / "watch-only.json",
                 folder / "a.signed.json", tmp_path / "README.txt"):
        path.write_text("fixture")
    monkeypatch.setattr(appliance, "TRANSFER", tmp_path)
    monkeypatch.setattr(appliance, "mount_transfer", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _prompt: "2")
    offered = {path.name for path in (tmp_path / "a.json", folder / "b.json")}
    selected = appliance._select_file(".json")
    out = capsys.readouterr().out
    assert selected.name in offered and "TRANSACTIONS/b.json" in out
    assert "watch-only" not in out and "signed" not in out and "  3." not in out


def test_file_names_with_control_characters_never_reach_the_screen(monkeypatch, capsys):
    """VFAT accepts names that repaint the console or reorder the shown text."""
    class Entry:
        def __init__(self, name):
            self.name = name

        def __lt__(self, other):
            return self.name < other.name

        def is_file(self):
            return True

        def relative_to(self, _root):
            return PurePosixPath(self.name)

    hostile = ["\x1b[2JNew POLICY SHA256.json", "a\u202egnp.json", "b\nc.json", "d\x9b2J.json",
               "x" * 75 + "  2. bitcoin-request.json",
               "\u770b" * 37 + "  2. bitcoin-request.json"]

    class Transfer:
        entries = [Entry(name) for name in [*hostile, "good.json"]]

        def __truediv__(self, _name):
            return SimpleNamespace(is_dir=lambda: False)

        def iterdir(self):
            return iter(self.entries)

    monkeypatch.setattr(appliance, "TRANSFER", Transfer())
    monkeypatch.setattr(appliance, "mount_transfer", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _prompt: "1")
    assert appliance._select_file(".json").name == "good.json"
    out = capsys.readouterr().out
    assert out == "Ignored 6 file(s) whose name is too long or not plain ASCII.\n  1. good.json\n"


def test_signed_file_is_written_next_to_its_request(monkeypatch, tmp_path):
    request = tmp_path / "TRANSACTIONS" / "evm.json"
    monkeypatch.setattr(appliance, "_select_file", lambda _suffix: request)
    answers = iter(["0x000000000000000000000000000000000000dEaD", "1000", "a" * 64])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))
    calls = []
    monkeypatch.setattr(appliance, "_run_cli", calls.append)
    appliance._sign_evm()
    assert calls[0][calls[0].index("--out") + 1] == str(request.with_name("evm.signed.json"))


ANCHOR = "a" * 64


def test_paper_restore_needs_both_addresses_and_never_overwrites(monkeypatch, tmp_path):
    vault = tmp_path / "wallet.vault"
    monkeypatch.setattr(appliance, "VAULT", vault)
    calls = []
    monkeypatch.setattr(appliance, "_run_cli", calls.append)
    answers = iter(["tb1qpaper", "0xPaper"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))
    appliance._restore_wallet()
    assert calls == [["recover", "--offline-ack", "--i-have-paper-backup",
                      "--expected-btc=tb1qpaper", "--expected-evm=0xPaper"]]
    vault.write_text("existing encrypted test fixture")
    appliance._restore_wallet()
    assert len(calls) == 1


@pytest.mark.parametrize("answers,expected", [
    (["a", ANCHOR], ["show"]),
    (["b", "3", "20000", ANCHOR], ["set-limit", "--field", "btc_max_fee_sats", "--value", "20000"]),
    (["c", "tb1qfriend", "--label", ANCHOR], ["verify-address", "--network", "bitcoin-testnet",
                                       "--address=tb1qfriend", "--label=--label"]),
    (["c", "0xFriend", "Alice", ANCHOR], ["verify-address", "--network", "sepolia",
                                   "--address=0xFriend", "--label=Alice"]),
    (["a", ""], None), (["b", "3", "20000", "A" * 64], None), (["c", "0xFriend", "Alice", "0" * 63], None),
    (["b", "5", "1"], None), (["b", "1", "-1"], None), (["b", "1", ""], None), (["x"], None),
])
def test_policy_maintenance_menu_routes_only_known_actions(monkeypatch, tmp_path, answers, expected):
    vault = tmp_path / "wallet.vault"
    monkeypatch.setattr(appliance, "VAULT", vault)
    calls = []
    monkeypatch.setattr(appliance, "_run_cli", calls.append)
    replies = iter(answers)
    monkeypatch.setattr("builtins.input", lambda _prompt: next(replies))
    appliance._maintain_policy()
    vault.write_text("fixture")
    appliance._maintain_policy()
    assert calls == []  # wallet and policy must both exist first
    policy = tmp_path / "wallet.vault.policy"
    policy.write_text("fixture")
    appliance._maintain_policy()
    prefix = ["policy", "--file", str(policy), "--expected-policy-sha256", ANCHOR, "--action"]
    assert calls == ([] if expected is None else [[*prefix, *expected]])
