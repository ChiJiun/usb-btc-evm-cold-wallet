# Online Companion (Issue #17, Phase 1+2)

## Issue #17 · BTC／Sepolia 圖形介面操作（測試網）

Windows Portable Companion 由 PR #50 提供免安裝執行檔；以此文件與 [Windows Portable 指南](WINDOWS_PORTABLE_COMPANION.md) 共同操作。**線上端僅讀取公開 watch-only 匯出，不匯入 seed、私鑰、助記詞或解密 Vault**。

1. 在首頁匯入離線錢包提供的 watch-only 公開檔案，分別選擇 Sepolia ETH 或 Bitcoin Testnet。畫面會列出完整收款地址，按「複製收款地址」後仍應和離線畫面核對。BTC 僅掃描已匯出的收款地址和固定 20 個找零地址。
2. 按「更新餘額」查詢指定的 Sepolia RPC／Bitcoin testnet Esplora。RPC 是不可信來源，逾時或失敗不可沿用舊餘額作為已確認狀態；準備交易時後端會重新獨立查詢並套用現有政策。
3. 輸入收款地址及十進位金額（ETH 最多 18 位小數、BTC 最多 8 位），選擇費率或使用估算。後端用整數 Wei／Satoshi 計算費用及預估總支出，畫面顯示完整收款地址、精確金額、費用、找零及請求雜湊。確認核對摘要才可下載標準 USB-B 交易交換檔。
4. 將待簽檔移至可信離線裝置，在**離線 GUI** 獨立核對收款人、金額、費用、帳戶、鏈別、BTC UTXO 與找零，再逐筆人工確認並簽章。線上介面沒有簽章功能。離線簽署結果返回後，選擇結果檔，由現有後端密碼學驗證及逐欄核對；不符會拒絕。
5. 只有簽章驗證完成後，「確認廣播」才會開放，還需額外操作確認。廣播後查詢 pending／confirmed／reverted（EVM）或 pending／confirmed／reorg_suspected（BTC）。RPC 逾時或回傳不明時，**不自動重送、不自動重簽**；保留 Tx Hash／TxID，查詢可信資料來源後再決定下一步。

**重新開機後匯入簽章（單 USB 必經步驟）：** 重新開機進入離線簽署環境後，Companion 的交易 Session 一定會消失。回到 Windows 後依序操作：

1. 重新匯入同一份 `watch-only.json`。
2. 在「匯入已簽結果」（BTC 為「離線簽名」）選擇**原本下載的待簽交換檔**，按「恢復待簽交易」（BTC 為「恢復待簽 BTC 交易」）。待簽檔請保留到交易上鏈，不要刪除。
3. 重新核對畫面上的收款地址、金額與費用，再選擇離線簽章檔驗證並廣播。

恢復功能把待簽檔當成不可信輸入：只接受標準交換檔，EVM 逐欄重建，BTC 依匯入的公開帳戶重新組出 PSBT 並要求逐位元組相同。恢復只重建比對基準，不代表已授權；簽章仍須與每個欄位及錢包簽署者相符，廣播也仍需手動確認。它**不能偵測**整組 USB 檔案被換回舊版本；重複送出同一筆已簽交易只會得到同一個 Tx Hash，EVM 另會因 Nonce 已使用而在廣播前被擋下。

只記得 Tx Hash／TxID、沒有待簽檔時，可在頁面底部選擇測試網並輸入已知完整 Tx Hash／TxID 做唯讀查詢；此操作不能恢復原交易的簽署或廣播授權，也無法證明 RPC 回覆可信。

唯讀查詢只有在 EVM receipt 的交易雜湊、合法 `status` 與 `blockNumber` 完整且一致時，才會顯示 confirmed／reverted；如有 `blockHash`，也必須符合 32-byte hex。BTC 已確認狀態必須包含合法的 `block_hash`；回傳不完整或交易識別不符會拒絕，避免把不可信的節點資料誤判為已確認。BTC 廣播按鈕在網路請求開始前就會鎖定；逾時後重新讀取 BTC Session，若連刷新也失敗，按鈕維持停用，不提供重送捷徑。

瀏覽器 UI 不使用 localStorage、sessionStorage 或持久化秘密；核對勾選僅存於當前頁面記憶體。關閉 Online Companion 程式會清除揮發性交易 Session，已送出的鏈上交易不會因此撤銷。**跨 Windows／UEFI 開機自動尋找交易檔、USB 分割區、自動持久化 Session，以及真實設備驗收仍屬 #37／#43；目前只能手動挑選交換檔。** 請勿將測試網 POC 當作可管理真實資產的正式發行版。

自動化回歸測試：`node --check src/usb_cold_wallet/companion_static/companion.js`、`node --test tests/test_companion_ui.mjs`（本機 UI 流程／按鈕守衛），後端交易與攻擊向量沿用 `tests/test_companion.py`、`tests/test_companion_btc.py`，並受 GitHub Required CI 約束。模擬 RPC／DOM 測試不代表實體雙機或真實測試網已驗收。

---

> **Experimental Sepolia / Bitcoin testnet-only research prototype. No audit; do not use with real funds.**
> This program is intentionally **ONLINE** and handles **public information only**. It does not import, create, recover or export a mnemonic, vault or private key.
>
> **Phase 1+2 status:** Sepolia native ETH transfer UI/JSON-RPC/request/export/signed-tx verification/broadcast/status is implemented and tested with a local fake RPC. Bitcoin testnet BIP84 **confirmed UTXO discovery, PSBT v0 construction, offline signer result verification/finalization, explicit broadcast and status** are now implemented against a **fake Esplora** in automated tests. This is NOT a real-world Bitcoin / Sepolia spending verification. MetaMask/Snaps/WalletConnect and QR transport are separate issues (#22, #23, #18). The Offline GUI is #19, not part of this phase.

## Boundary between the two machines

| Connected Online Companion | Trusted physically offline USB Signer |
|---|---|
| Public watch-only BTC tpub / EVM Sepolia address | BIP39 seed and encrypted vault |
| Sepolia JSON-RPC / Bitcoin testnet Esplora: balance, nonce / UTXO, gas / fees | No RPC, no broadcasting |
| EIP-1559 **unsigned** transaction or Bitcoin PSBT v0 | Strictly re-check transaction and human-approved recipient / amount / fees / change |
| Download `evm-request` or `btc-request` envelope via USB-B | Read request and produce `evm-signed` or `btc-signed` envelope |
| Independently decode **signed raw transaction**, recover sender, compare *all* fields | Never export private material |
| On a separate explicit click, broadcast raw signed tx and query status | No network connection |

Do **not** plug the private-key-bearing USB-A or its vault into the online computer. An ordinary USB does not have a Secure Element or its own trusted display. A malicious online computer can change the request and recalculate the exchange checksum; **only the offline human review is authorization**. USB-B must carry data files only, not programs to execute.

## Release packaging boundary — offline image must exclude Online Companion

This repository's default development wheel includes both the online UI and
the offline signer for integration testing. **Do not install the default wheel
in the trusted offline Live USB image.** Before creating the appliance, build
a separate network-free wheel from a verified development wheel:

```bash
python -m build --no-isolation --wheel --outdir dist
python scripts/build_offline_wheel.py dist/*.whl dist/offline
```

The offline-only wheel retains the reviewed signing modules and the
`usb-cold-wallet` command; it excludes `companion_core.py`,
`companion_btc.py`, `companion_web.py`, bundled browser assets, and
`usb-cold-companion`. The builder uses a strict allowlist of cold-side
Python modules: any newly added wallet module fails the release build until
explicitly security reviewed. It regenerates and verifies the wheel RECORD.

The test suite validates wheel filtering and rejects unreviewed modules.
In GitHub Actions, it also builds the actual Python wheel and installs the
sanitized offline output into a temporary test directory, asserting that no
online module, browser asset or companion command exists. The separate
Live USB builder (#7) must **install only this verified offline wheel** and
check the image contents before an offline boot image can be accepted;
this appliance-level requirement is not yet implemented in #7. Online RPC,
Esplora, HTTP server, and web assets are never valid cold-side runtime
dependencies.

The Online Companion's `pack_envelope` / `unpack_envelope` now use the
same #11 strict validators as the offline signer. A SHA-256 exchange digest
is an integrity check, **never permission to sign or broadcast**.

## 1. Prepare a public watch-only export

On a **trusted physically isolated** signer, after creating a test-only wallet:

```bash
usb-cold-wallet --vault /offline/wallet.vault addresses --count 3 > /transport/watch-only.json
```

The merged #11 USB exchange interface provides integrity-only envelope export:

```bash
usb-cold-wallet --vault /offline/wallet.vault export-watch-only \
  --count 3 --out /transport/watch-only.json
```

On the Live USB appliance there is no shell: use Console menu option 8, which runs this
same export and writes `watch-only.json` to `TX_TRANSFER`.

The browser accepts **either** the original public JSON or #5's `watch-only` envelope. It checks Sepolia chainId = 11155111, EVM derivation path and address checksum, and independently derives the visible Bitcoin testnet receiving addresses from the public account tpub. This does **not** prove the file came from your specific offline wallet; compare the full address on both machines before funding.

A Bitcoin testnet tpub is non-secret public key data, but disclosing it impacts privacy.

## 2. Start the online UI

On the **ONLINE** computer only:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
usb-cold-companion --rpc-url https://YOUR-SEPOLIA-RPC \
  --btc-esplora https://blockstream.info/testnet/api \
  --open-browser
```

Open `http://127.0.0.1:8765` if it does not launch automatically. Use an HTTPS Sepolia endpoint or a localhost HTTP node. The endpoint is selected **on the command line**, not from an untrusted browser request. Avoid credential-containing RPC URLs (shell history / process listing can disclose keys). Prefer a personal localhost node or a non-secret/public HTTPS endpoint for testing. The UI displays only the endpoint origin, not query parameters.

The BTC Esplora URL must be HTTPS or a localhost HTTP node; requests use bounded responses, no redirects and no automatic re-send. The default public explorer can see your wallet's queried addresses, which **reduces privacy**. For meaningful wallet privacy, run an independently verified local Electrs/Esplora service.

The app only binds `127.0.0.1`, uses an ephemeral local API token, rejects non-local Host/Origin on writes, prevents cross-origin API access, has a restrictive CSP, and does not store the watch-only account/session in browser persistent storage. The pending transaction is **volatile**: restarting the server clears it. Reload the original exported request file to resume (see the first section). It is not a multiuser, remote/cloud-hosted wallet.

## 3. Spend **test** ETH

1. Import `watch-only.json` using the browser's file picker.
2. Click **更新餘額與預估費用**. The UI checks the RPC's `eth_chainId` and shows balance, pending nonce and gas estimates.
3. Enter full recipient address, ETH amount, and optional max fee (Gwei); click **建立並核對交易**. The server prepares a type-2 **Sepolia** native transfer with `gas=21000`, no calldata or access list, shows recipient, amount, nonce, maximum fee, maximum spend and a SHA-256 digest. It rejects insufficient balance and implausible fee quotes.
4. Download the merged #11 `evm-request` envelope or the legacy JSON option. Copy the data file to transport USB-B. This version does **not** implement QR.
5. On your **physically offline** Signer, independently check the full recipient, amount and independently stored policy hash, then unlock, review and sign:
   ```bash
   usb-cold-wallet --vault /offline/wallet.vault sign-evm \
     --request /transport/sepolia-unsigned-REQUEST_ID.json \
     --to 0xYOUR_INDEPENDENTLY_VERIFIED_RECIPIENT \
     --wei EXACT_AMOUNT_IN_WEI \
     --expected-policy-sha256 INDEPENDENT_CURRENT_POLICY_SHA256 \
     --out /transport/sepolia-signed.json
   ```
   The legacy `--tx /transport/sepolia-legacy-REQUEST_ID.json` remains supported, but it requires the same offline policy and external SHA-256 anchor. **Do not trust the online display as your only source for recipient/amount.** This CLI step remains until the future #19 offline GUI.
6. Copy signed output on USB-B to the online computer; choose **驗證離線簽章** in Companion. It supports the #5 `evm-signed` envelope **and** the legacy signed JSON. The Companion parses the raw EIP-1559 transaction, recovers the signer, and compares **chainId, sender, nonce, recipient, value, gas, both fee caps, calldata, access list, and tx hash** with the still-pending session. Only an exact match moves to `verified`.
7. Explicitly click **確認廣播已驗證的交易**. It rechecks the network and pending nonce, submits the **unchanged** raw signed tx with `eth_sendRawTransaction` and checks the returned hash. It will never auto-sign, auto-fee-bump, or auto-resend on timeout.
8. Click **查詢鏈上狀態**. This displays RPC-observed pending / included-success / reverted / not-found, with a warning on detected suspected reorg. Inclusion alone is not economic finality; do not confuse a single receipt with many confirmations.

**Local request ID and SHA-256 digest:** These are kept in the online session; the existing #5 v1 cold-signer reply does not echo a requestId. The Companion therefore binds the response by **recovering the sender and comparing every actual signed transaction field**, not by trusting a claim in the returned metadata. Adding a versioned cold-side request/response ID with digest echo requires coordinated #5 protocol changes; it is not silently claimed here.

## 4. Bitcoin testnet BIP84 transfer (new Phase 2)

1. From the offline signer (updated source), export **public** watch-only data as shown in §1. The Bitcoin section now includes public `master_fingerprint`, required to generate correct BIP32 derivation paths. **Older exports without it remain read-only.** This fingerprint and the tpub do not prove their own authenticity; compare BTC receive addresses and fingerprint against the trusted offline machine.
2. In Online Companion, choose **查詢 BTC 已確認餘額**. The configured Bitcoin testnet Esplora API queries confirmed UTXOs for the *exported* receiving address count and up to 20 internal change addresses. This is **limited discovery**, not a full wallet history synchronizer. Public Esplora sees your queried addresses.
3. Enter a **Bitcoin testnet native SegWit P2WPKH address**, BTC amount, optional fee rate (sat/vB), and maximum absolute miner fee (sats). The Companion selects up to 20 confirmed UTXOs, fetches their **original raw transactions** and independently verifies outpoint TXID/index, input value and script. It uses a conservative fee estimate, detects previously used change addresses from Esplora's chain+mem pool counters, sets no RBF / no locktime and builds BIP174 PSBT v0 with witness and non-witness prevouts plus BIP84 master fingerprint/path.
4. Download the merged #11 **BTC PSBT exchange** (`btc-request` envelope) or legacy PSBT (`--psbt` argument). Copy only the data file to USB-B and take it to physically offline computer.
5. Independently verify the complete recipient, amount, maximum miner fee, **actual change index**, and externally recorded policy SHA-256 on the Offline Signer:
   ```bash
   usb-cold-wallet --vault /offline/wallet.vault sign-btc \
     --request /transport/bitcoin-testnet-unsigned-REQUEST_ID.json \
     --to tb1qINDEPENDENTLY_VERIFIED_DESTINATION \
     --sats EXACT_SATOSHIS --max-fee-sats MAX_SATS \
     --change-index CHANGE_INDEX \
     --expected-policy-sha256 INDEPENDENT_CURRENT_POLICY_SHA256 \
     --out /transport/bitcoin-testnet-signed.json
   ```
   The legacy `--psbt /transport/bitcoin-testnet-legacy-REQUEST_ID.psbt` option remains supported and requires the same encrypted policy and independent anchor. If no change output, **omit** `--change-index`. Both signers must review/sign independently, and the hardened #2 branch imposes stronger independent PSBT validation. Do not sign anything based only on the connected PC's display.
6. Bring the signed JSON / #5 `btc-signed` envelope back to Online Companion and choose **驗證簽署 PSBT**. The Companion independently verifies each ECDSA signature, its sighash type, **all** PSBT unsigned fields and metadata against the original, and finalizes only the expected P2WPKH witnesses. Optional hardened-signer `finalized_tx_hex` must match the locally built signed transaction exactly.
7. **Explicitly** click **確認廣播 BTC Testnet** to submit the exact, already verified transaction to your configured Esplora. If transmission times out, treat it as ambiguous: **do not automatically resend**. Query the transaction ID and independently inspect the network before rebuilding.
8. Use **查詢 BTC 交易狀態** for mempool / confirmed / possible reorganization status. A public explorer is not a trusted consensus source, and a reported confirmation does not mean irreversibility.

Constraints: BIP84 testnet P2WPKH single-recipient payments only; maximum 20 inputs, two outputs, 20 change addresses, confirmed UTXOs only, absolute fee ceiling 50,000 sats, fee rate ceiling 250 sat/vB, no RBF or arbitrary scripts, no mainnet. Coin selection, current fee quote, change-address history and UTXO status depend on an **untrusted** Esplora. Multiple devices/wallet apps sharing the same xpub could produce change address reuse or spend conflicts; never trust the online scanner to be exhaustive. An offline signer cannot prove a UTXO is currently unspent. A full descriptor, master fingerprint attestation, robust gap-limit discovery, Bitcoin Core/Sparrow cross-reference fixtures and hardware acceptance are still future security requirements.

## 5. Limits / follow-ups

- **Bitcoin:** BIP84 P2WPKH **testnet only**, PSBT v0, 1–20 inputs, 1 recipient and optional change, transaction version 2/locktime 0/no RBF. Only confirmed UTXOs are considered, and raw previous transactions are checked against Esplora's claimed TXIDs, scripts and values. The new watch-only export includes a *public* `master_fingerprint`; older exports can still be viewed but **cannot create PSBT** until they are re-exported. This metadata does not independently authenticate the tpub: compare with the offline device. Current discovery scans the number of exported receiving addresses plus 20 change addresses; it is **not a complete account-history/gap-limit wallet**, cannot safely spend every possible BIP84 account UTXO, and may reuse an address if Esplora lies about its history. See the BTC section above. Independent Bitcoin Core/Sparrow end-to-end fixtures and extended descriptor discovery remain security work before broader release.
- **EVM:** Sepolia native ETH only. Unknown contract data, ERC-20, ERC-721, approvals, EIP-712, `personal_sign`, `eth_sign`, mainnet and arbitrary chain switching are unsupported. These must not be passed through via blind signing.
- **Session / persistence:** if the online Companion crashes or restarts after broadcasting, it loses the current transaction state; the transaction could already be in the network. Verify using the previously displayed/recorded Tx Hash before building a replacement. Resuming the original request file and signed file yields the same transaction hash, never a second payment. A returned RPC error or `not_found` does not prove the tx was never accepted.
- **RPC trust:** the online endpoint can lie about balance, nonce, gas quote, simulation or receipts. The offline signer knows none of this state and must independently check transaction policy. Showing an explorer result does not authenticate its contents.
- **Deployment:** run the Online Companion only on your own desktop, not as a public service, remote VM web server, browser extension, or shared server. Use a disposable known-compromised test vector in automated tests only.
- **Hardware sign-off:** no real physical offline setup or chain transaction was performed in CI/Devspace. The automated tests use fake RPC and publicly compromised mnemonic, not production funds.

## Developer tests

```bash
pytest -q
python -m compileall -q src tests
python -m build --wheel --no-isolation
```

See #17, #18, #19, #24 for the remaining product/security gates.