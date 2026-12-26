#!/usr/bin/env python3
"""Drive the real image through the whole single-USB flow in QEMU.

create wallet -> policy -> public export -> power off -> Companion requests ->
second boot -> sign Sepolia and BTC testnet, change the policy -> power off ->
Companion verifies -> restore the paper backup on a replacement USB.

The image has no network, shell or test hook. The harness only types on the
emulated keyboard, reads the VGA text screen and, while the guest is off, the
Windows-visible TX_TRANSFER partition. Chain data is synthetic: nothing is
broadcast, and every wallet here is disposable.
"""
from __future__ import annotations

import json
import mmap
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]

from embit import script, transaction  # noqa: E402

from scripts.verify_delayed_usb import require, wait_for, wait_for_boot_console  # noqa: E402
from usb_cold_wallet.companion_btc import NETWORK, BitcoinCompanion  # noqa: E402
from usb_cold_wallet.companion_core import CompanionSession, canonical  # noqa: E402

IMAGES = ROOT / "build/output/images"
TRANSFER_GUID = uuid.UUID("42f6f5d4-9310-5ac3-b5d4-1540cbe7d6b4")
PASSPHRASE = "qemu disposable passphrase"
EVM_TO = "0x000000000000000000000000000000000000dEaD"
PAYEE = "qemu payee"
BTC_TO = script.Script(b"\x00\x14" + b"\x11" * 20).address(NETWORK)
MENU = "\n> "
PAUSE = "press Enter to clear the screen: "
QCODES = {" ": "spc", "-": "minus", ".": "dot"}


class Qmp:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(15)
        self.sock.connect(str(path))
        self.stream = self.sock.makefile("rwb")
        json.loads(self.stream.readline())
        self.run("qmp_capabilities")

    def run(self, command, **arguments):
        self.stream.write(json.dumps({"execute": command, "arguments": arguments}).encode() + b"\n")
        self.stream.flush()
        while True:
            line = self.stream.readline()
            require(line, "QMP connection closed")
            response = json.loads(line)
            require("error" not in response, f"QMP {command} failed")
            if "return" in response:
                return response["return"]

    def monitor(self, line):
        return self.run("human-monitor-command", **{"command-line": line})

    def close(self):
        self.stream.close()
        self.sock.close()


def qcodes(char):
    if char.isupper():
        return ["shift", char.lower()]
    code = QCODES.get(char, char)
    require(code in QCODES.values() or re.fullmatch(r"[a-z0-9]", code), f"no key for {char!r}")
    return [code]


def screen_text(memory, origin, cursor):
    """Visible 80-column text up to the cursor; full rows are wrapped lines."""
    window = len(memory) // 2
    count = (cursor - origin) % window
    cells = [memory[2 * ((origin + i) % window)] for i in range(count)]
    text = "".join(chr(c) if 32 <= c < 127 else " " for c in cells)
    rows = [text[i:i + 80] for i in range(0, len(text), 80)]
    return "\n" + "".join(row if i == len(rows) - 1 or row[-1:] != " " else row.rstrip() + "\n"
                          for i, row in enumerate(rows))


def unwrapped(text):
    """A line that wraps exactly at a space looks like a short line; undo that."""
    return text.replace("\n", " ")


class Guest:
    def __init__(self, image, directory):
        self.serial, self.memory = directory / "serial.log", directory / "vga.bin"
        self.log, socket_path = directory / "qemu.log", directory / "qmp.sock"
        for stale in (self.serial, self.memory, socket_path):
            stale.unlink(missing_ok=True)
        with self.log.open("wb") as log:
            self.process = subprocess.Popen([
                "qemu-system-x86_64", "-machine", "q35", "-accel", "kvm", "-accel", "tcg",
                "-cpu", "max", "-smp", "2",
                "-m", "1536", "-display", "none", "-vga", "std", "-monitor", "none", "-net", "none",
                "-no-reboot", "-serial", f"file:{self.serial}",
                "-qmp", f"unix:{socket_path},server=on,wait=off", "-device", "qemu-xhci,id=xhci",
                "-kernel", str(IMAGES / "bzImage"), "-append",
                "console=tty1 console=ttyS0,115200 loglevel=7 rdinit=/sbin/init",
                "-drive", f"if=none,id=walletdisk,format=raw,file={image}",
                "-device", "usb-storage,bus=xhci.0,drive=walletdisk",
            ], stdout=log, stderr=log)
        try:
            wait_for(self.serial, self.process, lambda _: socket_path.exists(), 30)
            self.qmp = Qmp(socket_path)
            wait_for(self.serial, self.process, lambda data: "USB_WALLET_MEDIA_WAIT" in data, 180)
            wait_for_boot_console(self.serial, self.process, attach=True)
            self.expect(MENU)
        except BaseException:
            self.diagnose()
            self.stop()
            raise

    def screen(self):
        # Stopping the guest makes the CRTC index/data pair and the text atomic.
        self.qmp.run("stop")
        try:
            def port(address):
                return int(self.qmp.monitor(f"i /bx {address:#x}").split("=")[1], 16)

            index, crtc = port(0x3D4), []
            for register in (0x0C, 0x0D, 0x0E, 0x0F):
                self.qmp.monitor(f"o /bx 0x3d4 {register:#x}")
                crtc.append(port(0x3D5))
            self.qmp.monitor(f"o /bx 0x3d4 {index:#x}")
            self.qmp.run("pmemsave", val=0xB8000, size=0x8000, filename=str(self.memory))
        finally:
            self.qmp.run("cont")
        return screen_text(self.memory.read_bytes(), crtc[0] << 8 | crtc[1], crtc[2] << 8 | crtc[3])

    def expect(self, prompt, timeout=120):
        """Wait until the guest is really asking for this input at the cursor."""
        deadline = time.monotonic() + timeout
        while True:
            text = self.screen()
            if text.endswith(prompt) or unwrapped(text).endswith(prompt):
                return text
            require(self.process.poll() is None, "QEMU exited while waiting for a prompt")
            require(time.monotonic() < deadline, f"guest never showed prompt {prompt!r}")
            time.sleep(0.4)

    def answer(self, prompt, text, *, hidden=False, timeout=120):
        shown = self.expect(prompt, timeout)
        for char in text:
            self.qmp.run("send-key", keys=[{"type": "qcode", "data": code} for code in qcodes(char)],
                         **{"hold-time": 40})
            time.sleep(0.09)
        if not hidden:
            self.expect(prompt + text, 15)
        elif text:
            require(unwrapped(self.screen()).endswith(prompt), "hidden input was shown on the screen")
        self.qmp.run("send-key", keys=[{"type": "qcode", "data": "ret"}], **{"hold-time": 40})
        return shown

    def unlock(self, *, policy=False):
        self.answer("Vault encryption passphrase: ", PASSPHRASE, hidden=True)
        self.answer("Optional BIP39 passphrase (Enter if none): ", "", hidden=True)
        if policy:
            self.answer("Policy encryption passphrase: ", PASSPHRASE, hidden=True)

    def approve(self, challenge):
        self.answer(f"type '{challenge}': ", challenge)

    def finish(self, *evidence):
        output = self.answer(PAUSE, "")
        for expected in evidence:
            require(expected in unwrapped(output), f"guest output lacks {expected!r}")
        return output

    def power_off(self):
        self.answer(MENU, "6")
        require(self.process.wait(timeout=60) == 0, "guest poweroff returned nonzero")
        require("Power down" in self.serial.read_text(errors="replace"), "guest lacks kernel poweroff evidence")
        self.qmp.close()

    def diagnose(self):
        if hasattr(self, "qmp") and self.process.poll() is None:
            text = self.screen()
            print("(screen withheld: shows a mnemonic)" if "never photograph" in text else text)
        for path, limit in ((self.serial, 8192), (self.log, 4096)):
            if path.exists():
                print(path.read_text(errors="replace")[-limit:])

    def stop(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()


def transfer_offset(image):
    with image.open("rb") as handle:
        handle.seek(1024)
        entries = handle.read(128 * 128)
    for start in range(0, len(entries), 128):
        if uuid.UUID(bytes_le=entries[start + 16:start + 32]) == TRANSFER_GUID:
            return struct.unpack_from("<Q", entries, start + 32)[0] * 512
    raise RuntimeError("TX_TRANSFER partition missing")


def mtools(command, image, *arguments):
    """Act as the Windows PC: only TX_TRANSFER, only while the guest is off."""
    return subprocess.run([command, "-i", f"{image}@@{transfer_offset(image)}", *map(str, arguments)],
                          check=True, capture_output=True).stdout


def contains(path, needle):
    """Search every partition, including deleted and unallocated sectors."""
    with path.open("rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
        return data.find(needle) != -1


class SyntheticRpc:
    display_endpoint = "https://synthetic.invalid"

    def account_state(self, _address):
        return 10**18, 3

    def fee_quote(self):
        return 2_000_000_000, 1_000_000_000


class SyntheticEsplora:
    display_endpoint = "https://synthetic.invalid"

    def __init__(self, receive):
        self.receive = receive
        self.funding = transaction.Transaction(version=2, vin=[
            transaction.TransactionInput(b"\xab" * 32, 0, sequence=0xFFFFFFFF)
        ], vout=[transaction.TransactionOutput(150_000, script.address_to_scriptpubkey(receive))], locktime=0)

    def utxos(self, address):
        return [{"txid": self.funding.txid().hex(), "vout": 0, "value": 150_000,
                 "status": {"confirmed": True}}] if address == self.receive else []

    def activity(self, _address):
        return {"chain_stats": {"funded_txo_count": 0}, "mempool_stats": {"funded_txo_count": 0}}

    def previous(self, _txid):
        return self.funding

    def fee_rate(self):
        return 2


def companions(watch_only):
    """A freshly started Companion: nothing survives from before the reboot."""
    evm = CompanionSession(SyntheticRpc())
    evm.import_wallet(watch_only)
    btc = BitcoinCompanion(SyntheticEsplora(evm.wallet["bitcoin"]["receive_addresses"][0]))
    btc.import_wallet(evm.wallet)
    return evm, btc


def create_wallet(guest):
    guest.answer(MENU, "1")
    text = guest.expect("Enter LAST mnemonic word to confirm paper backup: ")
    words = re.search(r"never photograph it\.\s+([a-z\s]+?)\s+Never store", text)
    require(words, "mnemonic was not displayed once")
    mnemonic = " ".join(words[1].split())
    require(len(mnemonic.split()) == 24, "mnemonic is not 24 words")
    guest.answer("Enter LAST mnemonic word to confirm paper backup: ", mnemonic.split()[-1])
    guest.answer("Vault encryption passphrase: ", PASSPHRASE, hidden=True)
    guest.answer("Repeat passphrase: ", PASSPHRASE, hidden=True)
    guest.finish("Encrypted vault created")
    return mnemonic


def restore_wallet(guest, mnemonic, btc_address, evm_address):
    guest.answer(MENU, "9")
    guest.answer("copied from PAPER (tb1...): ", btc_address)
    guest.answer("copied from PAPER (0x...): ", evm_address)
    guest.answer("Paper BIP39 words (hidden input): ", mnemonic, hidden=True)
    guest.answer("Paper BIP39 passphrase (Enter if none): ", "", hidden=True)
    guest.approve("RESTORE TESTNET WALLET")
    guest.answer("Vault encryption passphrase: ", PASSPHRASE, hidden=True)
    guest.answer("Repeat passphrase: ", PASSPHRASE, hidden=True)


def finish_policy_change(guest, previous=None):
    output = guest.finish("POLICY SHA256")
    digest = re.search(r"must never be trusted\): ([0-9a-f]{64})", output)
    require(digest and digest[1] != previous, "new policy SHA256 was not displayed")
    return digest[1]


def create_policy(guest):
    guest.answer(MENU, "7")
    guest.unlock(policy=True)
    guest.answer("Repeat passphrase: ", PASSPHRASE, hidden=True)
    guest.approve("CREATE OFFLINE POLICY")
    return finish_policy_change(guest)


def export_watch_only(guest):
    guest.answer(MENU, "8")
    guest.unlock()
    guest.approve("EXPORT PUBLIC WATCH ONLY")
    guest.finish("PUBLIC watch-only envelope written")


def show_policy(guest, anchor):
    guest.answer(MENU, "10")
    guest.answer("Select a, b or c: ", "a")
    guest.answer("(64 lowercase hex): ", anchor)


def verify_payee(guest, anchor, address):
    guest.answer(MENU, "10")
    guest.answer("Select a, b or c: ", "c")
    guest.answer("(tb1... or 0x...): ", address)
    guest.answer("Label: ", PAYEE)
    guest.answer("(64 lowercase hex): ", anchor)
    guest.unlock(policy=True)
    guest.approve("VERIFY FULL ADDRESS")
    guest.answer("Re-enter full verified address: ", address)
    return finish_policy_change(guest, anchor)


def limit_evm_value(guest, anchor, wei):
    guest.answer(MENU, "10")
    guest.answer("Select a, b or c: ", "b")
    guest.answer("Select limit number: ", "1")
    guest.answer("New maximum (whole number): ", str(wei))
    guest.answer("(64 lowercase hex): ", anchor)
    guest.unlock(policy=True)
    guest.approve("CHANGE OFFLINE POLICY")
    return finish_policy_change(guest, anchor)


def select(guest, name):
    text = guest.expect("Select file number: ")
    choice = re.search(rf"(\d+)\. {re.escape(name)}", text)
    require(choice, "request file is not offered")
    guest.answer("Select file number: ", choice[1])


def sign_evm(guest, name, anchor, wei):
    guest.answer(MENU, "3")
    select(guest, name)
    guest.answer("recipient (0x...): ", EVM_TO)
    guest.answer("value in wei: ", str(wei))
    guest.answer("(64 lowercase hex): ", anchor)


def sign_btc(guest, name, anchor, pending):
    guest.answer(MENU, "4")
    select(guest, name)
    guest.answer("recipient (tb1...): ", BTC_TO)
    guest.answer("value in satoshis: ", str(pending["amount_sats"]))
    guest.answer("fee in satoshis: ", str(pending["fee_sats"]))
    guest.answer("(blank if no change): ", str(pending["change_index"]))
    guest.answer("(64 lowercase hex): ", anchor)


def main():
    require(shutil.which("mcopy"), "mtools is required")
    with tempfile.TemporaryDirectory(prefix="wallet-signing-") as name:
        directory = Path(name)
        image = directory / "usb.img"
        shutil.copyfile(IMAGES / "usb-cold-wallet.img", image)
        guest = None
        try:
            guest = Guest(image, directory)
            mnemonic = create_wallet(guest)
            anchor = create_policy(guest)
            export_watch_only(guest)
            guest.power_off()
            serial = guest.serial.read_text(errors="replace")
            print("PASS: guest created wallet and policy, exported public data and powered off")

            watch_only = mtools("mtype", image, "::/watch-only.json")
            evm, btc = companions(watch_only)
            evm.prepare(EVM_TO, "0.001")
            btc.prepare(BTC_TO, "0.0005")
            requests = {"sepolia-request.json": evm.request_raw_json(),
                        "bitcoin-request.json": canonical(btc.request_envelope())}
            for filename, content in requests.items():
                (directory / filename).write_bytes(content)
                mtools("mcopy", image, directory / filename, f"::/{filename}")

            guest = Guest(image, directory)
            wei, pending = evm.pending["tx"]["value"], btc.pending_view()
            stale = ("0" if anchor[0] != "0" else "1") + anchor[1:]
            sign_evm(guest, "sepolia-request.json", stale, wei)
            guest.finish("mismatched policy anchor")
            show_policy(guest, stale)
            guest.finish("mismatched policy anchor")
            show_policy(guest, anchor)
            guest.unlock(policy=True)
            # The typed anchor is echoed too: require the line printed after decryption.
            guest.finish(f"must never be trusted): {anchor}")
            sign_evm(guest, "sepolia-request.json", anchor, wei)
            guest.unlock(policy=True)
            guest.approve("UNVERIFIED RECIPIENT")
            guest.approve(f"SEPOLIA {EVM_TO[-8:]} {wei}")
            guest.finish("Signed transfer saved")
            previous, anchor = anchor, verify_payee(guest, anchor, BTC_TO)
            sign_btc(guest, "bitcoin-request.json", previous, pending)
            guest.finish("mismatched policy anchor")
            sign_btc(guest, "bitcoin-request.json", anchor, pending)
            guest.unlock(policy=True)
            # A payee verified on paper no longer needs the unverified-recipient step.
            guest.approve(f"BTC TESTNET {BTC_TO[-8:]} {pending['amount_sats']} {pending['fee_sats']}")
            guest.finish("Signed transfer saved")
            anchor = limit_evm_value(guest, anchor, wei - 1)
            sign_evm(guest, "sepolia-request.json", anchor, wei)
            guest.unlock(policy=True)
            guest.finish("Sepolia value/fee exceeds policy cap")
            guest.power_off()
            serial += guest.serial.read_text(errors="replace")
            print("PASS: guest kept vault and policy across reboot, enforced policy changes and signed both requests")

            evm, btc = companions(watch_only)
            evm.resume(requests["sepolia-request.json"])
            btc.resume(requests["bitcoin-request.json"])
            signed = [mtools("mtype", image, "::/sepolia-request.signed.json"),
                      mtools("mtype", image, "::/bitcoin-request.signed.json")]
            require(evm.accept_signed(signed[0])["stage"] == "verified", "Sepolia signature not verified")
            require(btc.accept_signed(signed[1])["stage"] == "verified", "BTC signature not verified")
            print("PASS: restarted Companion verified both guest signatures against the original requests")

            # The first USB is lost: only the paper words and addresses remain.
            replacement = directory / "replacement.img"
            shutil.copyfile(IMAGES / "usb-cold-wallet.img", replacement)
            guest = Guest(replacement, directory)
            paper = evm.wallet["bitcoin"]["receive_addresses"][0], evm.wallet["evm"]["address"]
            restore_wallet(guest, mnemonic, paper[0], EVM_TO)
            guest.finish("Recovery addresses disagree with paper records")
            restore_wallet(guest, mnemonic, *paper)
            guest.finish("Restored vault after BOTH independently recorded addresses matched")
            export_watch_only(guest)
            guest.power_off()
            serial += guest.serial.read_text(errors="replace")
            restored, _ = companions(mtools("mtype", replacement, "::/watch-only.json"))
            require(restored.wallet == evm.wallet, "restored wallet differs from the original")
            print("PASS: paper backup restored the same wallet on a replacement USB")
            for secret in (mnemonic, PASSPHRASE):
                require(secret not in serial, "secret reached the serial log")
                for media in (image, replacement):
                    require(not contains(media, secret.encode()), "secret stored unencrypted on the USB")
            print("PASS: no secret reached the serial log or was stored unencrypted on either USB")
        except BaseException:
            if guest is not None:
                guest.diagnose()
            raise
        finally:
            if guest is not None:
                guest.stop()


if __name__ == "__main__":
    main()
