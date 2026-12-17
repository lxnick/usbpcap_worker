# usbpcap_worker 0.1.0 硬體驗收紀錄（2026-12-17）

## 環境

| 項目 | 值 |
|---|---|
| 工具 | usbpcap_worker 0.1.0（工作目錄版本，尚未建立版控） |
| 主機 | Windows 11 Pro 10.0.26300，USBPcap 1.5.4.0 官方版（`\\.\USBPcap1`、`\\.\USBPcap2`） |
| 同時存在的 filter | `hhddmsusb`（Device Monitoring Studio） |
| worker | `run.cmd serve`，系統管理員終端機，預設設定（snaplen 65535、kernel buffer 4 MB、ring 64 MB / 60 s） |
| 對象 | Logitech receiver `046D:C534`，USBPcap2，位址 11 → 12（插拔後），port 3-1 |
| 分析工具 | Wireshark / tshark / capinfos 4.6.7 |
| 執行者 | 使用者執行 `tests/hardware-check.ps1`；延遲和 pcap 內容分析由 Claude 對同一批輸出執行 |

## 執行內容

1. `hardware-check.ps1 -Seconds 10`（移動滑鼠）：1 個 session
2. `hardware-check.ps1 -Seconds 20 -Replug`：2 個 session。**第一次期間沒有實際插拔**（pcap 裡只有位址 11，沒有 ABORT_PIPE），第二次有插拔
3. `hardware-check.ps1 -Seconds 2 -Runs 50`：50 個連續 session，目標在 session 之間持續 arm
4. 對正在執行的 worker 量測純 IPC 往返時間：一般權限 client，每次都重新連線，送 `status` 300 次（前 20 次當作暖機，不列入統計）

## 結果

| # | 驗收條件 | 結果 | 證據 |
|---|---|---|---|
| 1 | 只確認一次權限，之後擷取不跳視窗 | ✅ | 53 個 session 都由一般權限的 client 完成。worker 沒有任何提升權限的路徑；另外從一般權限 session 執行 `status` 確認連得上以系統管理員權限執行的 worker（DACL + medium integrity label 有效） |
| 2 | `start` 處理時間 < 1 ms；IPC 往返 < 5 ms（p95） | ✅ | worker 端 `start` 處理時間 0.016–0.126 ms（53 次）。純 IPC 往返（n=280）：p50 0.195 ms、**p95 0.288 ms**、p99 0.364 ms、max 0.514 ms。CLI 往返（包含 PowerShell 啟動 exe）10–17 ms |
| 3 | 能往前回溯（pre-roll 2 s） | ✅ | 50 次測試中抽查第 2、10、25、50 次：start 之前分別有 122、432、182、464 筆封包。前 3 個 session 是 arm 之後馬上 start，ring 裡只有 arm 之後約 20 ms 的資料，這是正確的行為（擷取從 arm 開始） |
| 4 | 和 hidapi 主機時間對齊 < 2 ms | ⏳ pending | 要搭配 CRA-Testing 的 HID 腳本 |
| 5 | 插拔追蹤 | ✅（有限） | 1 次插拔：`address_history` = 11,12。新位址從 GET_DESCRIPTOR(device) 開始的枚舉完整錄到，包含 SET_CONFIGURATION、**2 份 HID report descriptor**、65 個 SET_REPORT，插回 2.93 s 後恢復 interrupt 資料。用 relay 切 VBUS 10 次的測試還沒做 |
| 6 | 高負載不掉資料 | ⏳ 部分 | 53 個 session 都是 `window.complete = true`，但只有滑鼠的低負載；fuzz 速率的測試還沒做 |
| 7 | pcap 完整 | ✅ | 53/53 個 session 的 `capinfos` 都回傳 0 |
| 8 | 其他使用者連不上 | ⏳ pending | 同一使用者用一般權限連以系統管理員權限執行的 worker：✅ |
| 9 | 和 relay-worker 一起使用 | ⏳ pending | |
| 10 | 和 Wireshark 衝突時清楚回報 | ✅ | 外部程式（USBPcapCMD，等同 Wireshark 背景使用的程式）先佔用 USBPcap2 時，`arm` 回報 `FAILED: cannot open \\.\USBPcap2 for capture: another program (Wireshark, USBPcapCMD) is capturing this root hub, or the worker is not elevated`。外部程式結束後再 `arm` 立即成功（`reader_alive: true`，worker 不需要重啟）。反方向：worker 先 arm，再以系統管理員權限執行 USBPcapCMD，USBPcapCMD 顯示 `Couldn't open device - 5`（ACCESS_DENIED）後結束；worker 的 `reader_alive` 仍為 true，擷取持續（`last_win32_error` 0、`alloc_failures` 0） |
| — | 隱私過濾：只錄目標裝置 | ✅ | 所有 pcap 裡的位址都只有 11 或 12；同一個 root hub 上的 ST-Link（位址 10）、1D50:6018（位址 7、9）等裝置都沒有被錄到 |

## 發現

1. **位址 0 階段看不到**：插拔時錄不到位址分配前的封包（位址 0 的 GET_DESCRIPTOR、SET_ADDRESS）。拿評估時 USBPcapCMD 錄的插拔 pcap（CRA-Testing `runs/usbpcap-eval/20261217-113912-capture-046D-C534`）比對，同樣沒有位址 0 和 SET_ADDRESS。判斷是 USBPcap 在這台主機上的限制（位址分配由 hub 驅動內部完成，filter 看不到），**不是 worker 的問題**。需要這段資料的測試要改用 Beagle 這類線路層分析儀。
2. **`hardware-check.ps1` 的統計方式錯誤（已修正）**：原本用 `usb.bDescriptorType == 0x22 || usbhid.data || usb.setup.bRequest` 判斷，HID 類別請求和沒有解析過的 HID interrupt 資料都不會被算到，造成「有錄到 HID report descriptor 卻顯示 0」。已改成依 transfer type 和 Info 欄位分類，並用上面的插拔 pcap 離線驗證（2 份 HID report descriptor、65 個 SET_REPORT、103 個控制請求）。另外加上 `-WarmupSeconds`（預設 3 s），讓第一個 session 的 pre-roll 也有資料。
3. worker 本身**沒有發現缺陷**。

## 範圍聲明

以上只證明：在這台主機上，對這個 full-speed HID 複合裝置，以低負載、單次插拔的情境下觀察到的行為。高負載、多次插拔、時間對齊、多使用者隔離和 Wireshark 衝突都還沒有驗證。
