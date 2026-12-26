# 單 USB 製作與使用手冊（測試網）

> **僅供 Bitcoin testnet 與 Ethereum Sepolia 測試。尚未通過實體 USB 安全驗收，請勿存放真實資產。**

整個流程只用一支 USB：平常在 Windows 使用 Companion 建立交易，簽署時從同一支 USB 開機進入離線系統。

## 需要準備

- 一支可清空的 USB（8 GB 以上），刷寫會清除全部資料。
- x86_64、可從 USB 以 UEFI 開機的電腦。映像沒有 Secure Boot 簽章，必要時需由你自行在韌體停用 Secure Boot。
- 紙和筆。需要抄寫：24 個助記詞、第一個 BTC 地址、Sepolia 地址、政策 SHA256。

映像有三個 GPT 分割區：

| 分割區 | 用途 | Windows 是否顯示 |
| --- | --- | --- |
| `USBCOLD_EFI` | 開機程式與離線系統 | 否 |
| `COLD_VAULT` | 只存加密的 `wallet.vault` 與 `wallet.vault.policy` | 否 |
| `TX_TRANSFER` | Companion、公開帳戶與交易檔 | 是 |

Windows 隱藏分割區只是避免誤觸，不是防寫；有管理員權限的惡意程式仍可改寫整支 USB。

## 1. 取得映像並調整容量

1. 從同一個成功的 CI run 下載 `testnet-only-NOT-A-RELEASE-usb-cold-wallet` 與 `Windows-Portable-Companion-unsigned`，或依 [BUILD.md](BUILD.md) 自行建置。
2. 核對 `usb-cold-wallet.img` 與 `USBColdCompanion.exe` 的 SHA-256。
3. 映像是固定大小，**直接刷到較大的 USB 會因 GPT 備份表位置不符而被離線系統拒絕**。先依 USB 的實際位元組容量產生刷寫檔。以下兩個指令都要在本專案的原始碼資料夾執行：

   ```powershell
   python -m scripts.prepare_usb_capacity_image usb-cold-wallet.img prepared.img --capacity-bytes 31457280000 --expected-sha256 <映像的 SHA-256>
   ```

   ```powershell
   python scripts/verify_image.py prepared.img
   ```

   `31457280000` 是範例，請換成你的 USB 容量。

## 2. 刷寫

用能顯示目標裝置名稱與容量的工具刷寫 `prepared.img`，刷寫前核對裝置，完成後做讀回驗證。本專案不提供自動刷寫指令。

接著把核對過的 `USBColdCompanion.exe` 複製到 `TX_TRANSFER` 的 `COMPANION` 資料夾。

## 3. 第一次離線開機

1. 完全關機，拔掉網路線與其他 USB 儲存裝置，從 UEFI 選單選這支 USB。
2. 畫面會列出安全檢查。只要有一項 `FAIL`，系統就進入 lockdown，只能關機；請把畫面內容記下來再排查，不要繞過。
3. 每個操作結束後畫面會停住，抄完需要的內容再按 Enter；按下後畫面會清空。
4. 進入操作後，等待密碼、助記詞或確認文字超過 10 分鐘（抄寫或輸入助記詞時為 30 分鐘）會自動取消並鎖定錢包，重新選一次選項即可。
5. 主選單、輸入收款地址等選單提問，以及操作結束後的停頓都**沒有時限**。建立錢包後助記詞會一直留在畫面上，抄完請立刻按 Enter，不要離開。

依序操作：

| 選項 | 動作 | 要抄在紙上的內容 |
| --- | --- | --- |
| `1` | 建立錢包，設定至少 12 個字元的密碼 | 24 個助記詞（不要拍照） |
| `2` | 顯示公開地址 | 第一個 BTC 地址與 Sepolia 地址，紙本復原時兩個都要核對 |
| `7` | 建立加密的簽署政策；先輸入錢包密碼，再輸入兩次政策密碼（可相同） | `POLICY SHA256`，64 個字元 |
| `8` | 把公開帳戶匯出為 `TX_TRANSFER/watch-only.json` | |
| `6` | 關機 | |

「Optional BIP39 passphrase」沒有使用就直接按 Enter。若有使用，每次都必須輸入相同內容，忘記就無法取回錢包。

`watch-only.json` 已存在時不會覆寫，要重新匯出請先在 Windows 刪除舊檔。

## 4. 在 Windows 建立交易

1. 執行 `TX_TRANSFER\COMPANION\USBColdCompanion.exe`，匯入 `watch-only.json`。
2. 核對畫面的地址與紙本相同，再領取測試幣。
3. 更新餘額，輸入收款地址、金額與費用上限，建立交易。
4. 核對摘要後下載待簽檔，複製到 `TX_TRANSFER` 根目錄或 `TRANSACTIONS` 資料夾。**待簽檔請保留到交易完成**，回來驗證簽章時還要用。
5. 把收款地址、金額抄下來。BTC 另外抄費用（sats）與找零索引。離線系統會要求你獨立輸入，不能只相信交易檔。
6. 安全退出 USB，關機。

離線系統輸入的是最小單位：1 ETH = 10^18 wei，1 BTC = 10^8 sats。

## 5. 離線簽署

從 USB 開機，選 `3`（Sepolia ETH）或 `4`（BTC testnet）：

1. 選擇待簽檔。
2. 輸入第 4 節抄下的收款地址與金額；BTC 另需最高手續費與找零索引（沒有找零就按 Enter）。
3. 輸入紙本上的政策 SHA256。
4. 輸入錢包密碼、BIP39 passphrase、政策密碼。
5. 核對畫面的完整地址、金額與費用，再照提示輸入確認文字。不在通訊錄的收款人會多一次 `UNVERIFIED RECIPIENT` 確認。

已簽檔會寫在待簽檔旁邊，檔名結尾是 `.signed.json`。選 `6` 關機。

任何一項不符都會拒簽，不會產生已簽檔。

## 6. 回 Windows 驗證並廣播

1. 開啟 Companion，重新匯入 `watch-only.json`。
2. 選擇第 4 節的**待簽檔**，按「恢復待簽交易」。
3. 核對摘要，選擇 `.signed.json` 驗證簽章。
4. 按「確認廣播」，記下 Tx Hash／TxID，再查詢狀態。逾時或結果不明時只查詢，不要重送。

詳細行為與限制見 [ONLINE_COMPANION.md](ONLINE_COMPANION.md)。

## 7. 復原與政策維護

**從紙本復原（選項 `9`）：** 只在沒有 `wallet.vault` 的 USB 上執行，例如重新刷寫之後。輸入紙本上的第一個 BTC 地址、Sepolia 地址與助記詞；兩個地址都相符才會寫入。政策不會一起復原，必須重新執行 `7` 並抄下新的 SHA256。

**檢視或變更政策（選項 `10`）：** 可以查看限額、修改單項限額，或加入已離線核對的收款地址。三者都要先輸入紙本上目前的政策 SHA256，避免被換回的舊政策變成可信政策。每次變更都會產生**新的** SHA256，請更新紙本並劃掉舊值；舊的 SHA256 會被拒簽。

變更時畫面會先後顯示兩次新的 SHA256，內容相同，以最後的 `POLICY SHA256` 那一行為準。如果沒有出現那一行（例如中途出錯），**先不要關機**：用選項 `10` 的 `a` 輸入新值核對，再試舊值，並確認顯示的限額。新值被接受就更新紙本；只有舊值被接受代表沒有存成功，請重做變更。USB 接回 Windows 之後就不要再退回使用舊值；如果那時新值也不被接受，就重新刷寫並從紙本復原。

政策密碼或紙本 SHA256 遺失時無法繼續簽署，需要重新刷寫後從紙本復原。

## 8. 更新到新版映像

冷端不連網，也不會自動更新。更新就是重新刷寫，**USB 上的 vault、政策與交易檔都會清除**，所以順序不能顛倒。

**如果是因為舊版有安全問題才更新，跳過步驟 2 和 3：** 不要再用舊映像開機，也不要廣播它簽的交易，並先看 [SECURITY.md](../SECURITY.md) 判斷是否要換新錢包。

1. 確認紙本上有完整助記詞、BIP39 passphrase（如果有設定）、第一個 BTC 地址與 Sepolia 地址。缺任何一項就先不要更新；只缺地址時，可以從先前複製到 Windows 的 `watch-only.json` 查到。
2. 用**舊系統**開機，趁 vault 還在時核對：
   - 選 `2`，照紙本輸入 BIP39 passphrase（沒有就直接按 Enter），再逐字確認紙本上的兩個地址。地址抄錯時，刷寫後的選項 `9` 會拒絕復原。
   - 選 `10` 再選 `a`，輸入紙本上目前的政策 SHA256 與密碼，抄下自訂限額與已核對地址，刷寫後就查不到了。
   - 冷端沒有功能可以在刷寫前驗證紙本助記詞。只要有任何字看不清楚或不確定，就不要刷寫。
3. 還沒廣播的已簽交易先在 Windows 完成廣播；需要的 `watch-only.json` 與交易檔先複製出來。
4. 依第 1、2 節取得新映像、核對 SHA-256、調整容量並刷寫。先移走上次的 `prepared.img`，或改用新的檔名：檔案已存在時調整容量的指令會報錯並保留舊檔，忽略錯誤就會把舊版刷回去。
5. 開機後選 `9` 從紙本復原，兩個地址都相符才會寫入。
6. 選 `7` 重新建立政策，抄下新的 SHA256 並劃掉舊值；自訂限額與已核對地址要用 `10` 重新設定。
7. 選 `8` 匯出公開帳戶，在 Windows 重新匯入並核對地址沒有改變。

Companion EXE 也要換成同一次建置的版本，並重新核對 SHA-256。

## 常見問題

| 現象 | 原因與處理 |
| --- | --- |
| `LOCKDOWN` | 安全檢查未通過。看上方的 `FAIL`；常見原因是插了另一支相同映像的 USB，或刷寫時沒有先調整容量 |
| `TX_TRANSFER unavailable or ambiguous` | 找不到交換分割區，或同時有多個。只保留這支 USB，選 `5` 重新掃描 |
| `No matching transfer file` | 待簽檔不在根目錄或 `TRANSACTIONS`，或副檔名不是 `.json`／`.psbt` |
| 已簽檔已存在 | 不會覆寫。先在 Windows 確認並移走舊的 `.signed.json` |
| Companion 顯示沒有待簽交易 | 先完成第 6 節步驟 2 |

## 重要限制

- 一般 USB 沒有 Secure Element；解鎖期間私鑰會在這台電腦的記憶體內。
- 沒有 Secure Boot 或防回滾。惡意的 Windows 可以改寫開機映像，也可以把整支 USB 還原成舊內容。
- `TX_TRANSFER` 上的交易檔與公開帳戶會透露交易紀錄。絕不可放入助記詞、passphrase、`wallet.vault` 或私鑰。
- 待簽檔的 SHA-256 只檢查完整性，不能證明來源；授權只來自你在離線畫面的核對。
- 主網、ERC-20、合約呼叫與盲簽都不支援。
- 使用獨立交換 USB 的舊流程見 [PHYSICAL_TWO_USB_TESTNET_CHECKLIST.md](PHYSICAL_TWO_USB_TESTNET_CHECKLIST.md)。
