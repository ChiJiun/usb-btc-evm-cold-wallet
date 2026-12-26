"""Single-purpose text console for the bootable air-gapped appliance."""
from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys
import time

VAULT = Path("/mnt/cold-vault/wallet.vault")
TRANSFER = Path("/mnt/transfer")
BOOT_CHECKS = Path("/run/usb-wallet/boot-checks.txt")
LOCKDOWN = Path("/run/usb-wallet/lockdown")
CONSOLE_STARTED = Path("/run/usb-wallet/console-started")
BOOT_PARENT_FILE = Path("/run/usb-wallet/boot-parent")
VAULT_DEVICE_FILE = Path("/run/usb-wallet/vault-device")
TRANSFER_DEVICE_FILE = Path("/run/usb-wallet/transfer-device")
SAFE_MOUNT_OPTIONS = "rw,noexec,nodev,nosuid,sync,fmask=0177,dmask=0077"
SYS_BLOCK = Path("/sys/class/block")
DEV_ROOT = Path("/dev")
KERNEL_PRINTK = Path("/proc/sys/kernel/printk")
DIAGNOSTIC_HELPER = Path("/usr/libexec/usb-wallet-identify-media")
MEDIA_PROBE_TIMEOUT = 10
MEDIA_COMMAND_TIMEOUT = 10
_pending_media_command: subprocess.Popen | None = None


def _signal_diagnostic(mode: str) -> None:
    """Use the same bounded, best-effort serial diagnostic as startup."""
    try:
        subprocess.run(
            [sys.executable, str(DIAGNOSTIC_HELPER), "--serial", mode],
            check=False, timeout=4, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.TimeoutExpired):
        pass


def _signal_console_ready(*, locked: bool = False) -> None:
    _signal_diagnostic("lockdown-ready" if locked else "console-ready")


def _mount_info(path: Path) -> tuple[str, str, set[str]] | None:
    try:
        entries = Path("/proc/mounts").read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    needle = str(path)
    for line in entries:
        fields = line.split()
        if len(fields) >= 4 and fields[1] == needle:
            return fields[0], fields[2], set(fields[3].split(","))
    return None


def _mounted(path: Path) -> bool:
    return _mount_info(path) is not None


def _block_parent(device: str) -> str | None:
    try:
        resolved = (Path("/sys/class/block") / Path(device).name).resolve(strict=True)
    except OSError:
        return None
    parent = resolved.parent.name
    if not (Path("/sys/class/block") / parent).exists():
        return None
    return parent


def _usb_mass_storage(entry: Path) -> bool:
    """Require kernel sysfs USB ancestry, not merely a spoofable FAT label."""
    try:
        resolved = entry.resolve(strict=True)
    except (OSError, RuntimeError):
        return False
    parts = resolved.parts
    return any(
        re.fullmatch(r"usb[0-9]+", parts[i])
        and re.fullmatch(r"[0-9]+-[0-9]+(?:\.[0-9]+)*", parts[i + 1])
        for i in range(len(parts) - 1)
    )


def _fat_label(partition: Path) -> str | None:
    """Recognize FAT12/16/32 with 512-byte sectors without util-linux.

    BusyBox blkid in the embedded image lacks the query flags used by the
    original console. Reject ambiguous or malformed transfer devices.
    """
    try:
        with partition.open("rb") as handle:
            sector = handle.read(512)
        if (len(sector) != 512 or sector[510:512] != b"\x55\xaa" or
                sector[11:13] != b"\x00\x02"):
            return None
        fat_type = b"FAT32   " if sector[82:90] == b"FAT32   " else sector[54:62]
        if fat_type not in (b"FAT12   ", b"FAT16   ", b"FAT32   "):
            return None
        label = sector[71:82] if fat_type == b"FAT32   " else sector[43:54]
        return label.decode("ascii").rstrip(" ")
    except (OSError, ValueError, UnicodeError):
        return None


def _transfer_candidates() -> list[str]:
    """Identify exact FAT-labelled SCSI/USB partitions using sysfs."""
    matches: list[str] = []
    try:
        entries = list(SYS_BLOCK.iterdir())
    except OSError:
        return matches
    for entry in entries:
        if (not re.fullmatch(r"sd[a-z]+[1-9][0-9]*", entry.name) or
                not (entry / "partition").is_file()):
            continue
        device = DEV_ROOT / entry.name
        if device.is_symlink():
            continue
        if not _usb_mass_storage(entry):
            continue
        if _fat_label(device) == "TX_TRANSFER":
            matches.append(str(device))
    return matches


def _unique_transfer_device() -> str | None:
    """Allow legacy separate USB, or the exact boot-verified single-USB partition."""
    devices = _transfer_candidates()
    if len(devices) != 1:
        return None
    device = devices[0]

    try:
        boot_parent = BOOT_PARENT_FILE.read_text(encoding="utf-8").strip()
        vault_device = VAULT_DEVICE_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not re.fullmatch(r"sd[a-z]+", boot_parent):
        return None

    parent = _block_parent(device)
    if not parent or device == vault_device:
        return None

    if parent != boot_parent:
        # Preserve the original two-USB policy for legacy images.
        return device

    # Same-parent media is allowed only when S01airgap verified the complete
    # three-partition GPT layout and persisted the exact transfer device path.
    try:
        expected = TRANSFER_DEVICE_FILE.read_text(encoding="ascii").strip()
    except OSError:
        return None
    if expected != device or not re.fullmatch(r"/dev/sd[a-z]+[1-9][0-9]*", expected):
        return None
    return device


def _safe_transfer_mount(expected_source: str) -> bool:
    info = _mount_info(TRANSFER)
    if info is None:
        return False
    source, filesystem, options = info
    return (
        source == expected_source
        and filesystem == "vfat"
        and {"rw", "noexec", "nodev", "nosuid", "sync", "fmask=0177", "dmask=0077"} <= options
    )


def security_status() -> list[str]:
    try:
        boot_lines = BOOT_CHECKS.read_text(encoding="utf-8").splitlines()
    except OSError:
        return ["FAIL: boot security audit missing"]

    status = [line for line in boot_lines if line.startswith(("PASS:", "FAIL:"))]
    stages = [line for line in boot_lines if line.startswith("INFO:")]
    if not status:
        return stages + ["FAIL: boot security audit contained no checks"]
    status = [line for line in boot_lines if line.startswith(("INFO:", "PASS:", "FAIL:"))]

    try:
        boot_parent = BOOT_PARENT_FILE.read_text(encoding="utf-8").strip()
        vault_device = VAULT_DEVICE_FILE.read_text(encoding="utf-8").strip()
        if not boot_parent or not vault_device:
            raise ValueError
        status.append("PASS: verified boot/vault device identity remains available")
    except (OSError, ValueError):
        status.append("FAIL: verified boot/vault device identity missing")

    status.append(
        "PASS: live network stack absent"
        if not Path("/proc/net").exists()
        else "FAIL: live /proc/net exists"
    )
    try:
        swaps = Path("/proc/swaps").read_text(encoding="utf-8").strip().splitlines()
        status.append(
            "PASS: live swap remains disabled"
            if len(swaps) <= 1
            else "FAIL: active swap detected"
        )
    except OSError:
        status.append("FAIL: unable to inspect live swap state")

    # A successful boot audit is historical evidence only. A user may insert,
    # remove or remount USB media after S01airgap has finished; the console must
    # re-check the same live mount and block-device boundaries as the Tk signer.
    try:
        from .gui import runtime_audit
        safe, findings = runtime_audit()
        if safe:
            status.append("PASS: current RAM root, vault and transfer mounts audited")
        else:
            status.extend(line for line in findings if line.startswith("FAIL:"))
            status.append("FAIL: live appliance runtime audit rejected signing")
    except Exception:
        status.append("FAIL: unable to complete live appliance runtime audit")
    return status


def _security_locked(status: list[str]) -> bool:
    return (LOCKDOWN.exists() or _media_command_marker().exists()
            or any(item.startswith("FAIL:") for item in status))


def _kill_media_worker(process: subprocess.Popen) -> None:
    # A signal can stay pending in a blocked kernel I/O call. Never wait here.
    try:
        process.kill()
    except ProcessLookupError:
        pass


def _bounded_transfer_device() -> str | None:
    # The worker only reads sysfs and FAT headers. Its one-line result is
    # bounded by the device name, and it cannot change mounts or write media.
    process = subprocess.Popen(
        [sys.executable, "-I", "-c",
         "from usb_cold_wallet.appliance import _unique_transfer_device; "
         "print(_unique_transfer_device() or '')"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
    )
    try:
        output, _ = process.communicate(timeout=MEDIA_PROBE_TIMEOUT)
    except subprocess.TimeoutExpired:
        LOCKDOWN.touch()
        print("FAIL: TX_TRANSFER probe timed out; wallet operations locked.", flush=True)
        _kill_media_worker(process)
        return None
    finally:
        process.stdout.close()
    device = output.decode("ascii", errors="replace").strip()
    if process.returncode == 0 and re.fullmatch(r"/dev/sd[a-z]+[1-9][0-9]*", device):
        return device
    return None


def _media_command_marker() -> Path:
    return LOCKDOWN.with_name("media-command-pending")


def _media_command_quiescent() -> bool:
    global _pending_media_command
    marker = _media_command_marker()
    if _pending_media_command is not None and _pending_media_command.poll() is not None:
        marker.unlink()
        _pending_media_command = None
    # A respawned console cannot prove an earlier console's worker exited.
    return not marker.exists()


def _run_media_command(arguments: list[str]) -> bool:
    global _pending_media_command
    marker = _media_command_marker()
    if not _media_command_quiescent():
        return False
    try:
        marker.touch(exist_ok=False)
    except FileExistsError:
        return False
    try:
        _pending_media_command = subprocess.Popen(arguments, stdin=subprocess.DEVNULL)
    except OSError:
        marker.unlink()
        raise
    try:
        return _pending_media_command.wait(timeout=MEDIA_COMMAND_TIMEOUT) == 0
    except subprocess.TimeoutExpired:
        LOCKDOWN.touch()
        print(f"FAIL: {arguments[0]} timed out; wallet operations locked.", flush=True)
        _kill_media_worker(_pending_media_command)
        return False
    finally:
        _media_command_quiescent()


def mount_transfer() -> bool:
    # Public integration callers may invoke this without the console menu.
    # Never mount removable exchange media after a failed boot audit.
    if LOCKDOWN.exists() or not _media_command_quiescent():
        return False
    TRANSFER.mkdir(parents=True, exist_ok=True)
    device = _bounded_transfer_device()
    if device is None or LOCKDOWN.exists() or not _media_command_quiescent():
        return False
    if _mounted(TRANSFER):
        return _safe_transfer_mount(device)
    success = _run_media_command(
        ["mount", "-t", "vfat", "-o", SAFE_MOUNT_OPTIONS, device, str(TRANSFER)],
    )
    if success and _safe_transfer_mount(device):
        return True
    # A failed or unexpected new mount must not remain usable.
    if not LOCKDOWN.exists():
        unmount_transfer()
    return False


def _try_mount_transfer() -> bool:
    """Menu entry point: a media I/O error is a refusal, not a console crash."""
    try:
        return mount_transfer()
    except OSError:
        return False


def _unmount_path(path: Path) -> bool:
    # Inspect the actual mount table before and after unmount. A failed read
    # is not equivalent to an absent mount.
    def mounted():
        lines = Path("/proc/mounts").read_text(encoding="utf-8").splitlines()
        if not lines or any(len(line.split()) < 4 for line in lines):
            raise ValueError("invalid mount table")
        return any(line.split()[1] == str(path) for line in lines)
    try:
        if not _media_command_quiescent():
            return False
        if not mounted():
            return True
        return _run_media_command(["umount", str(path)]) and not mounted()
    except (OSError, ValueError):
        return False


def unmount_transfer() -> bool:
    return _unmount_path(TRANSFER)


def _rescan_transfer() -> bool:
    """Attended option 5, with live audit before and after changing mounts."""
    if _security_locked(security_status()):
        print("FAIL: runtime audit rejected TX_TRANSFER re-scan.", flush=True)
        return False
    if not unmount_transfer():
        print("FAIL: TX_TRANSFER unmount failed; re-scan cancelled.", flush=True)
        return False
    if not _try_mount_transfer():
        print("TX_TRANSFER not found or unsafe.", flush=True)
        return False
    if _security_locked(security_status()):
        if not unmount_transfer():
            print("FAIL: TX_TRANSFER cleanup failed.", flush=True)
        # A failed live audit cannot be reset by mounting another partition.
        LOCKDOWN.touch()
        print("FAIL: TX_TRANSFER post-mount runtime audit failed.", flush=True)
        return False
    print("TX_TRANSFER mounted.", flush=True)
    _signal_diagnostic("transfer-ready")
    return True


def _poweroff() -> bool:
    """Normal shutdown only; no forced halt and no silent error."""
    print("Power off requested; closing removable filesystems.", flush=True)
    try:
        LOCKDOWN.touch()
        if not _media_command_quiescent():
            print("FAIL: a removable filesystem command is still unconfirmed; power off cancelled.", flush=True)
            return False
        # An unavailable mount table is not evidence that media is unmounted.
        Path("/proc/mounts").read_text(encoding="utf-8")
        if not unmount_transfer() or not _unmount_path(VAULT.parent):
            print("FAIL: removable filesystem unmount failed; power off cancelled.", flush=True)
            return False
        if not _run_media_command(["sync"]):
            print("FAIL: filesystem sync failed; power off cancelled.", flush=True)
            return False
        if not _run_media_command(["poweroff"]):
            print("FAIL: poweroff command failed; system remains locked.", flush=True)
            return False
    except (OSError, UnicodeError):
        print("FAIL: shutdown operation unavailable; system remains locked.", flush=True)
        return False
    print("Poweroff accepted by OS; waiting for hardware shutdown.", flush=True)
    return True


def _attended_poweroff() -> None:
    if _poweroff():
        # BusyBox poweroff requests shutdown from PID 1. Do not exit into its
        # tty1 respawn loop while shutdown is in progress.
        time.sleep(10)
        print("Poweroff requested but system is still running; retry option 6.", flush=True)


CLEAR_SCREEN = "\033[H\033[2J\033[3J"
PAUSE = "\nCopy anything you need, then press Enter to clear the screen: "


def _discard_typeahead() -> None:
    """An extra Enter typed earlier must not skip the pause."""
    try:
        import termios
    except ImportError:
        return  # Not the Linux appliance.
    try:
        termios.tcflush(sys.stdin, termios.TCIFLUSH)
    except (termios.error, OSError, ValueError):
        pass  # Not a terminal: nothing was typed ahead.


def _quiet_kernel_console() -> None:
    """Keep kernel messages off the screen the operator copies from.

    Only emergencies still print. Everything remains available in dmesg.
    """
    try:
        KERNEL_PRINTK.write_text("1", encoding="ascii")
    except OSError:
        pass  # Cosmetic only; never a reason to skip the security checks.


def _clear_after_restart() -> None:
    """init restarts a killed console; its last screen may still show a mnemonic.

    The first start keeps the kernel messages needed to diagnose a failed boot.
    """
    try:
        CONSOLE_STARTED.touch(exist_ok=False)
    except OSError:  # Restarted, or impossible to tell.
        print(CLEAR_SCREEN, end="", flush=True)


def _run_cli(arguments: list[str]) -> None:
    # Revalidate after user prompts/media selection, not only when the menu
    # was drawn. The child also rechecks while handling sensitive operations.
    if _security_locked(security_status()):
        print("LOCKDOWN: live USB safety audit failed; operation cancelled.")
        return
    try:
        result = subprocess.run(
            [sys.executable, "-m", "usb_cold_wallet.cli", "--vault", str(VAULT), *arguments],
            check=False,
            env={**os.environ, "USB_WALLET_APPLIANCE": "1"},
        )
        if result.returncode < 0:
            # Kernel messages are silenced, so this is the only explanation.
            print(f"\nOPERATION ABORTED: wallet process killed (signal {-result.returncode}). "
                  "Do not assume that anything was saved.")
        # The menu reprints a full page: without a pause a small screen loses
        # the policy SHA256, addresses or error.
        _discard_typeahead()
        input(PAUSE)
    finally:
        # Also when interrupted: a mnemonic may be on the screen.
        print(CLEAR_SCREEN, end="", flush=True)


WATCH_ONLY_EXPORT = "watch-only.json"
WATCH_ONLY_COUNT = "5"
SIGNED_SUFFIX = ".signed.json"
MAX_SHOWN_NAME = 80


def _select_file(suffix: str | tuple[str, ...]) -> Path | None:
    if not _try_mount_transfer():
        print(
            "TX_TRANSFER unavailable or ambiguous. "
            "Use the verified single-USB transfer partition or one separate legacy VFAT USB."
        )
        return None
    suffixes = (suffix,) if isinstance(suffix, str) else suffix
    try:
        folder = TRANSFER / "TRANSACTIONS"
        files = sorted(
            p for p in [*TRANSFER.iterdir(), *(folder.iterdir() if folder.is_dir() else ())]
            if p.is_file() and p.name.lower().endswith(suffixes)
            and p.name.lower() != WATCH_ONLY_EXPORT and not p.name.lower().endswith(SIGNED_SUFFIX)
        )
        # A hostile name could carry escape codes that repaint this screen, or
        # wrap onto the next row and pose as another entry. Full-width characters
        # take two columns, so only ASCII makes the length limit a column limit.
        shown = [p for p in files if p.name.isascii() and p.name.isprintable()
                 and len(p.relative_to(TRANSFER).as_posix()) <= MAX_SHOWN_NAME]
        unsafe, files = len(files) - len(shown), shown
    except OSError:
        print("TX_TRANSFER could not be read; operation cancelled.")
        return None
    if unsafe:
        print(f"Ignored {unsafe} file(s) whose name is too long or not plain ASCII.")
    if not files:
        print(f"No matching transfer file ({', '.join(suffixes)}) found.")
        return None
    for index, path in enumerate(files, start=1):
        print(f"  {index}. {path.relative_to(TRANSFER).as_posix()}")
    try:
        selected = int(input("Select file number: "))
        if not 1 <= selected <= len(files):
            raise ValueError("selection out of range")
        return files[selected - 1]
    except (ValueError, IndexError):
        print("Invalid selection.")
        return None


def _new_wallet() -> None:
    if VAULT.exists():
        print("Encrypted vault already exists; refusing to overwrite it.")
        return
    print("After creation use option 2 and also copy the FIRST BTC and the Sepolia address")
    print("to the same PAPER: restoring from paper requires both.")
    _run_cli(["init", "--offline-ack", "--i-have-paper-backup"])


def _restore_wallet() -> None:
    """Restore from paper only; the CLI matches both addresses before writing."""
    if VAULT.exists():
        print("Encrypted vault already exists; refusing to overwrite it.")
        return
    btc = input("First Bitcoin TESTNET receive address copied from PAPER (tb1...): ").strip()
    evm = input("Sepolia address copied from PAPER (0x...): ").strip()
    _run_cli(["recover", "--offline-ack", "--i-have-paper-backup",
              f"--expected-btc={btc}", f"--expected-evm={evm}"])


def _addresses() -> None:
    if not VAULT.exists():
        print("Create or restore a test wallet first.")
        return
    _run_cli(["addresses", "--count", "5"])


def _export_watch_only() -> None:
    """Write only PUBLIC watch-only data for the Windows Companion.

    Reuses the reviewed CLI export (integrity envelope, explicit approval,
    create-only atomic write). The vault is never copied to TX_TRANSFER.
    """
    if not VAULT.is_file():
        print("Create or restore a test wallet first.")
        return
    if not _try_mount_transfer():
        print(
            "TX_TRANSFER unavailable or ambiguous; public export cancelled. "
            "Use the verified single-USB transfer partition or one separate legacy VFAT USB."
        )
        return
    output = TRANSFER / WATCH_ONLY_EXPORT
    print("Exports PUBLIC addresses and BTC account tpub only (privacy-sensitive, not secret).")
    print(f"An existing TX_TRANSFER/{WATCH_ONLY_EXPORT} is never overwritten; delete it on Windows first.")
    _run_cli(["export-watch-only", "--count", WATCH_ONLY_COUNT, "--out", str(output)])


def _initialize_policy() -> None:
    """Explicitly create the encrypted policy; the hash must be kept separately."""
    if not VAULT.is_file():
        print("Create or recover the encrypted wallet before initializing its policy.")
        return
    policy_path = VAULT.with_name(VAULT.name + ".policy")
    if policy_path.exists() or policy_path.is_symlink():
        print("Policy exists; refusing overwrite. Use option 10 to view or change it.")
        return
    # Said first: the screen is cleared as soon as the operation ends.
    print("Have PAPER ready: copy the final POLICY SHA256 before you press Enter to clear the")
    print("screen. Signing requires it and never reads it from the USB.")
    print("Enter the vault passphrase, then the policy passphrase twice (it may be the same).")
    _run_cli(["policy", "--file", str(policy_path), "--action", "init"])


POLICY_LIMITS = ("evm_max_value_wei", "evm_max_fee_wei", "btc_max_fee_sats", "btc_max_fee_rate_sat_vb")


def _maintain_policy() -> None:
    policy_path = VAULT.with_name(VAULT.name + ".policy")
    if not VAULT.is_file() or not policy_path.is_file():
        print("Create the wallet (1) and its policy (7) first.")
        return
    print("  a. Show limits and verified addresses")
    print("  b. Change one limit")
    print("  c. Add a recipient address verified offline")
    choice = input("Select a, b or c: ").strip().lower()
    if choice == "a":
        arguments = ["show"]
    elif choice == "b":
        for index, field in enumerate(POLICY_LIMITS, start=1):
            print(f"  {index}. {field}")
        selected = input("Select limit number: ").strip()
        value = input("New maximum (whole number): ").strip()
        if selected not in ("1", "2", "3", "4") or not re.fullmatch(r"[0-9]{1,30}", value):
            print("Invalid selection or value; policy unchanged.")
            return
        arguments = ["set-limit", "--field", POLICY_LIMITS[int(selected) - 1], "--value", value]
    elif choice == "c":
        address = input("Full recipient address (tb1... or 0x...): ").strip()
        label = input("Label: ").strip()
        network = "sepolia" if address.startswith("0x") else "bitcoin-testnet"
        arguments = ["verify-address", "--network", network, f"--address={address}", f"--label={label}"]
    else:
        print("Invalid selection.")
        return
    # Same gate as signing: a rolled-back policy must not become trusted here.
    anchor = _paper_policy_anchor()
    if anchor is None:
        return
    if choice != "a":
        print("A successful change prints a NEW policy SHA256: replace the one on paper.")
    _run_cli(["policy", "--file", str(policy_path), "--expected-policy-sha256", anchor,
              "--action", *arguments])


def _paper_policy_anchor() -> str | None:
    """Do not derive a trusted policy anchor from the same mutable USB."""
    digest = input("Current policy SHA256 copied from independent PAPER (64 lowercase hex): ").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        print("Missing or invalid independent policy anchor; signing cancelled.")
        return None
    return digest


def _sign_evm() -> None:
    source = _select_file(".json")
    if source is None:
        return
    recipient = input("Independently verified Sepolia recipient (0x...): ").strip()
    wei = input("Independently verified value in wei: ").strip()
    anchor = _paper_policy_anchor()
    if anchor is None:
        return
    output = source.with_name(source.stem + SIGNED_SUFFIX)
    # Appliance JSON transport is always the bounded #5/#11 request envelope.
    # Do not pre-read untrusted USB content here and then read it again in the
    # CLI: a malicious device could present different bytes between reads.
    _run_cli([
        "sign-evm", "--request", str(source), "--to", recipient,
        "--wei", wei, "--out", str(output),
        "--expected-policy-sha256", anchor,
    ])


def _sign_btc() -> None:
    source = _select_file((".psbt", ".json"))
    if source is None:
        return
    recipient = input("Independently verified Bitcoin TESTNET recipient (tb1...): ").strip()
    sats = input("Independently verified value in satoshis: ").strip()
    max_fee = input("Maximum acceptable fee in satoshis: ").strip()
    change = input("Expected BIP84 change index (blank if no change): ").strip()
    anchor = _paper_policy_anchor()
    if anchor is None:
        return
    output = source.with_name(source.stem + SIGNED_SUFFIX)
    # The suffix decides only the transport parser. JSON is always a strict
    # btc-request envelope; content is read exactly once by the CLI parser.
    source_flag = "--request" if source.suffix.lower() == ".json" else "--psbt"
    args = [
        "sign-btc", source_flag, str(source), "--to", recipient,
        "--sats", sats, "--max-fee-sats", max_fee, "--out", str(output),
        "--expected-policy-sha256", anchor,
    ]
    if change:
        args.extend(["--change-index", change])
    _run_cli(args)


def main() -> int:
    os.environ["HISTFILE"] = "/dev/null"
    _quiet_kernel_console()
    _clear_after_restart()
    shutdown_requested = False
    normal_ready = False
    locked_ready = False
    while True:
        print("\n=== USB BTC + EVM COLD WALLET ===")
        print("TESTNET DEVELOPMENT BUILD — NOT APPROVED FOR MAINNET ASSETS")
        status = security_status()
        for item in status:
            print(item)
        if shutdown_requested or _security_locked(status):
            print("\nLOCKDOWN: wallet creation/signing is disabled because a boot security check failed or shutdown was requested.")
            print("6) Power off")
            if not locked_ready:
                _signal_console_ready(locked=True)
                locked_ready = True
            if input("> ").strip() == "6":
                shutdown_requested = True
                _attended_poweroff()
            continue
        # This is emitted only after the live runtime audit passed and the
        # single-purpose console reached its attended menu.
        if not normal_ready:
            _signal_console_ready()
            normal_ready = True
        print("\n1) Create encrypted TESTNET wallet")
        print("2) Show public BTC testnet + Sepolia addresses")
        print("3) Sign Sepolia native ETH transaction")
        print("4) Sign Bitcoin testnet PSBT")
        print("5) Re-scan TX_TRANSFER USB")
        print("6) Power off")
        print("7) Initialize encrypted offline signing policy (record SHA256 on paper)")
        print("8) Export PUBLIC watch-only account to TX_TRANSFER (for Windows Companion)")
        print("9) Restore wallet from PAPER backup")
        print("10) View or change signing policy and verified addresses")
        choice = input("> ").strip()
        if choice == "1":
            _new_wallet()
        elif choice == "2":
            _addresses()
        elif choice == "3":
            _sign_evm()
        elif choice == "4":
            _sign_btc()
        elif choice == "5":
            _rescan_transfer()
        elif choice == "7":
            _initialize_policy()
        elif choice == "8":
            _export_watch_only()
        elif choice == "9":
            _restore_wallet()
        elif choice == "10":
            _maintain_policy()
        elif choice == "6":
            shutdown_requested = True
            _attended_poweroff()
        else:
            print("Unknown option.")


if __name__ == "__main__":
    raise SystemExit(main())
