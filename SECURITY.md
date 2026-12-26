# Security policy

**EXPERIMENTAL. TESTNET ONLY. NOT AUDITED. Do not use with real assets.**

This repository is a research prototype and cannot claim any equivalent of commercial hardware wallet protection.

- Do not generate or import a valuable production mnemonic into a networked PC, VPS, VM, GitHub Actions, or cloud container.
- A cold wallet requires a **trusted physically offline host**. No software flag can prove that the host hardware is clean.
- Never submit mnemonic, BIP39 passphrase, encrypted vault, recovered private keys or device debug dumps in Issues, PRs or logs.
- For a suspected vulnerability, disclose details privately to the repository owner using GitHub's private vulnerability reporting if available. Do not post exploits with live wallet secrets.
- The test mnemonic in `tests/` is intentionally public and compromised.
- Run the security regression tests and review any dependency changes before adopting new code.
- Hardware wallet-grade protections (screen, secure element, MCU-enforced non-exportability) are **not** present.
- Our signing policy explicitly rejects BTC mainnet and EVM mainnet, unknown outputs, unknown EVM transaction fields and arbitrary contract calls.

**In-scope for later review:** transaction malleability, BIP32 path deception, PSBT parser denial-of-service, fee policy, memory handling, vault KDF parameter validation, USB malware, supply-chain attacks, malicious input JSON, recovery correctness.

Contact: open a minimally detailed issue for coordination, without publishing a live exploit or secret.

## Updates and withdrawal

- Only the current `main` branch is maintained. Older images and Companion builds receive no fixes; there is no automatic update, and the offline image never contacts a network.
- Updating means verifying and flashing a new image, then restoring from paper. See `docs/USB_SETUP.md`, section 8.
- If a build turns out to be unsafe, stop using that image and its Companion, do not connect the USB to any host except to reflash it, and do not sign or broadcast with it. If the mnemonic may have been exposed, reflashing is not enough: create a new wallet on a trusted offline host and move the test funds there. The old wallet must first be restored on a fixed image to sign that transfer. One USB holds one vault: use a second USB (never connect both while signing) or reflash one USB for each wallet in turn.
- No public release exists yet. A published release must never be replaced in place (see `docs/RELEASE_VERIFICATION.md`). If one has to be withdrawn, its notes must say so and a new version must supersede it; this step is manual and has not been exercised.
