# usbpcap_worker 設計（v0.2，2026-12-17）

> 取代上層 repo 的 `docs/usbpcap-worker-design.md`（v0.1 草案）。評估依據見上層 `docs/evaluation-20261217.md`。
> 本文件記錄**已確定的決策**、介面和驗收條件；使用方式見 [README](../README.md)。

## 1. 已確定的決策

| # | 決策 | 理由 |
|---|---|---|
| D1 | 驅動用**官方正式版 USBPcap**（Microsoft 簽章），不修改、不重新發布 | 自己發布驅動需要 EV 憑證送 attestation 簽章，或讓測試機開 TESTSIGNING。公司內部測試憑證要等管理機制建立後再說 |
| D2 | 以**原生 C11 + Win32 API**（x64，MinGW gcc）實作，單一執行檔 | 和 FirmwareFramework 的 `relay-worker` 同一套做法，不依賴 .NET 或 Python runtime，方便沿用 |
| D3 | **跳過 v0.1 的「常駐 USBPcapCMD 子程式」**，直接呼叫驅動 IOCTL | USBPcapCMD 的 BSD-2 原始碼可以直接用 gcc 編譯沿用；少一個子程式要管理，停止流程也能確實掌控 |
| D4 | pipe 傳輸格式用 **JSON（一個 message 一個物件）**，不用 relay-worker 的固定大小 binary struct | 裝置清單、session 的長度不固定；之後的 MCP 和 HTTP 可以直接轉送 |
| D5 | pipe **明確設定 DACL**：只允許 SYSTEM 和啟動 worker 的使用者 SID，加上 medium integrity label 和 `PIPE_REJECT_REMOTE_CLIENTS` | worker 以系統管理員權限執行，用預設 DACL 的話一般權限的 client 寫不進去；也要防止其他使用者連線 |
| D6 | **每個 root hub 共用一個擷取 handle**，位址 bitmap 取聯集，切片時再依封包標頭的位址分流 | 官方驅動從 1.4.0.0 起，每個 root hub 只允許一個擷取 handle |
| D7 | 伺服器指令是 `serve`；`start` 保留給 session | relay-worker 用 `start` 啟動 worker，但這裡 `start` 已經是擷取指令 |
| D8 | worker 和 CLI client 是同一個 exe | 沿用 relay-worker 的做法，部署只需要一個檔案 |

## 2. 模組

| 檔案 | 職責 | 來源 |
|---|---|---|
| `src/devices.c` | 列舉 `\\.\USBPcap1..64` → root hub → 各 port（`IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX`）→ 外接 hub 遞迴；用 driver key 對應 SetupAPI 取得名稱 | 改寫自 USBPcapCMD `enum.c`（BSD-2） |
| `src/capture.c` | 開啟 `\\.\USBPcapN`（overlapped）、`SET_SNAPLEN` / `SETUP_BUFFER` / `START_FILTERING`、讀取執行緒、dry-run 合成資料 | 參考 USBPcapCMD `thread.c` |
| `src/pcapio.c` | pcap 串流解析（可處理被切斷的 record、壞資料）、寫出 pcap | 新寫 |
| `src/ring.c` | 每個 hub 一個 ring buffer，同時有大小上限和時間上限，切片時依位址過濾 | 新寫 |
| `src/worker.c` | pipe server（每個連線一個執行緒）、目標、session、各指令 | 新寫 |
| `src/client.c` / `src/main.c` | CLI 轉 JSON 請求、輸出、exit code | 新寫 |
| `src/json.c` | 小型 JSON 讀寫，worker 和 MCP 共用（含把解析結果原樣寫回的 `jw_value`） | 新寫（不引入第三方程式碼） |
| `src/pcapsum.c` | 原生 pcap 摘要：endpoint 統計、控制請求解碼、pipe 事件、session mark；不輸出 interrupt/bulk payload | 新寫 |
| `src/mcp.c` | `usbpcap_mcp.exe`：stdio JSON-RPC 2.0 MCP server，轉送到 pipe | 新寫 |

## 3. 執行緒與鎖

- 全域狀態（裝置表、目標、session、hub 指標）由 `g.lock` 保護。
- `stop` 和 `snapshot` 只在持鎖時建立選取範圍，並用 `session_refs` 鎖定（pin）目標；**收集 ring 和寫檔都在鎖外進行**，所以大檔案寫入不會拖慢同時送來的 `start`。
- `disarm` 遇到 `session_refs > 0` 會拒絕，確保寫檔期間 hub capture 不會被關閉。
- ring 有自己的 SRW lock，讀取執行緒只取 ring lock。

## 4. 指令和 JSON

指令：`status`、`devices`、`arm`、`disarm`、`start`、`mark`、`stop`、`snapshot`、`shutdown`。欄位定義以 README 和 `--json` 的實際輸出為準。

給使用端（CRA-Testing）的承諾不變：
- 透過 `devices`、`arm`、`start`、`mark`、`stop`、`snapshot` 這 6 個指令使用；
- 輸出是 `capture.pcap` 加上 `session.json`（`schema_version: 1`）；
- PASS/FAIL 由使用端判斷，worker 只負責觀測。

## 5. MCP 前端（0.2.0 已實作）

`usbpcap_mcp.exe`：stdio 上的 JSON-RPC 2.0 MCP server，一行一則訊息。**以一般權限執行**，每個 tool 呼叫轉成一次 pipe 請求，本身不持有任何擷取狀態。程式碼在 `src/mcp.c`，和 worker 共用 `json.c`、`client.c`、`util.c`、`pcapio.c`。

| MCP tool | 對應指令 | 說明 |
|---|---|---|
| `usb_status` | `status` | 唯讀；建議第一個呼叫 |
| `usb_list_devices` | `devices` | 唯讀；讓 AI 用名稱或 VID/PID 找到目標 |
| `usb_arm` | `arm` | 必須明確指定目標；說明文字警告會錄到按鍵內容 |
| `usb_disarm` | `disarm` | |
| `usb_start` / `usb_mark` / `usb_stop` | 同名指令 | 回傳 session_id、pcap 路徑和 `session.json` 內容 |
| `usb_snapshot` | `snapshot` | |
| `usb_summarize` | 不經過 worker | 原生解析 pcap，回傳摘要 |

| 決策 | 內容 | 理由 |
|---|---|---|
| M1 | 不提供 shutdown tool | AI 不應該停掉使用者以系統管理員權限啟動的 worker |
| M2 | 從不嘗試啟動或提升 worker；worker 不在時回傳 `isError`，並請使用者自己啟動 | 提升權限必須由人確認 |
| M3 | 參數依公開的 schema 驗證（多出來的名稱、型別錯誤、缺少必要參數），錯誤以 `isError` 回傳 | 讓模型可以自己修正；同時擋掉打錯字的參數 |
| M4 | 結果同時放在 text（JSON 字串）和 `structuredContent`（協定 ≥ 2025-06-18 時） | 相容新舊 client |
| M5 | **摘要改用原生 C 解析，不用 tshark**（和原規劃不同） | 不依賴 Wireshark 安裝；避免對解析器的攻擊面；速度快（1458 筆約 13 ms）；而且 tshark 4.6.7 標不出 hidapi 送出的 SET_REPORT，原生解析器可以 |
| M6 | interrupt、bulk、isochronous 的 payload **一律不回傳**；控制傳輸的資料只有在 `include_control_data` 時才回傳（hex，每個階段最多 64 bytes） | 原規劃是完全不回傳原始資料；控制傳輸（descriptor、SET_REPORT）是韌體測試的重點，而且不含按鍵內容，所以改成需要明確開啟才回傳 |
| M7 | `usb_summarize` 只讀 worker output root 以內的檔案（用 `session_id`，或 `.pcap` 路徑經正規化後檢查） | 避免 AI 讀取任意檔案 |
| M8 | 容忍串流開頭的 UTF-8 BOM | .NET Framework 的 stdin writer 在 console 為 UTF-8 時會先送 BOM（測試時實際遇到） |

摘要內容：每個位址和 endpoint 的筆數（含資料傳輸之間的最大間隔）、解碼後的控制請求（名稱、wValue 說明、USBD status、latency）、pipe 事件（拔除時的 ABORT_PIPE）、session 的 mark。有 `session.json` 時，時間以 session 開始為 0（pre-roll 為負值）。class request 的名稱假設是 HID 或 CDC，不解碼介面類別。同一個摘要器也提供給 CLI：`usbpcap_worker summarize --pcap FILE`。

支援的協定版本：`2025-11-25`、`2025-06-18`、`2025-03-26`、`2024-11-05`；不認得的版本回應 `2025-06-18`。

HTTP（再下一步）：由 worker 用 Winsock 只綁 `127.0.0.1`，每次請求都要帶啟動時產生的 token，URL 是 `/v1/<cmd>`，body 用同一套 JSON。

## 6. 驗收條件

| # | 條件 | 怎麼量 | 狀態 |
|---|---|---|---|
| 1 | 啟動時只確認一次權限，之後的擷取都不跳視窗 | `hardware-check.ps1 -Runs 50` | ✅ 53 個 session |
| 2 | worker 端 `start` 處理時間 < 1 ms；client 往返 < 5 ms（p95，不含啟動 client 程式） | 回應裡的 `timing` 欄位；client 用 QPC 量 | ✅ worker 端 0.016–0.126 ms；IPC p95 0.288 ms |
| 3 | 能往前回溯：`start` 之前 2 秒的封包有在 pcap 裡 | 先插拔再 start，確認枚舉有被錄到 | ✅ start 之前有 122–464 筆 |
| 4 | 時間對齊：hidapi 送 SET_REPORT 的主機時間和 pcap 時間戳差距 < 2 ms | 搭配 CRA-Testing 的 HID 腳本 | ✅ 誤差上限 0.07 ms（50/50） |
| 5 | 插拔追蹤：位址改變後仍持續擷取，`address_history` 正確 | `-Replug`，relay 切 VBUS 10 次 | ✅ 有限（1 次插拔）；10 次 pending |
| 6 | 高負載下 `window.complete = true`，而且沒有 `alloc_failures` | fuzz 速率，調整 buffer | 部分（只測過低負載） |
| 7 | pcap 一定完整 | capinfos | ✅ 53/53 |
| 8 | 權限隔離：其他使用者連不上 pipe | 換一個帳號測試 | ✅ 部分（DACL、Low IL、遠端路徑都拒絕；第二帳號 pending） |
| 9 | 和 relay-worker 一起使用：兩邊的 QPC 時間能互相比對 | | ✅ 部分（dry-run QPC 一致；實際切電 pending） |
| 10 | 和 Wireshark 衝突時清楚回報 | Wireshark 擷取同一個 hub 時執行 `arm` | ✅ 雙向（外部先佔用時回報清楚、可恢復；worker 先佔用時外部程式被拒、worker 不受影響） |

dry-run 結果只證明 IPC 和 session 流程正確，**不算硬體證據**。硬體驗收紀錄見 [validation-20261217.md](validation-20261217.md)。

## 7. 已知限制（0.1.0）

- **USBPcap 看不到位址 0 階段**（位址分配前的 GET_DESCRIPTOR、SET_ADDRESS），USBPcapCMD 也一樣（2026-12-17 實測）。插拔後的枚舉從新位址的 GET_DESCRIPTOR(device) 開始錄起，HID report descriptor 有錄到。

- 插拔後必須回到同一個 root hub；同一個 root hub 上如果有兩個相同 VID/PID 的裝置，插拔後無法區分。
- 驅動不會回報 kernel buffer 掉了多少資料；目前只能從 ring 的淘汰和配置失敗間接判斷。高負載下的掉資料率要靠驗收條件 6 量測。
- 裝置表在有目標時每 1 秒輪詢一次（還沒用 `CM_Register_Notification`）；插拔後要等最多 `refresh_ms` 才會更新位址。不過開了 `--follow-replug` 時，驅動會先自動擷取新裝置，所以不會漏掉資料。
- 目前沒有提供 `install-task.cmd`（登入時以最高權限執行的排程範例）。
