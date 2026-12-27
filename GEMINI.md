# GEMINI.md — 系統與開發規範（nautilus-binance-rsi）

> **致接手開發的 AI Agent / 工程師**：本文件為 `nautilus-binance-rsi`（倉庫：`Alexloi4071/ScalableX-OPD-RSI`）的最高工程規範。所有技術選型、參數紅線、撮合規則、配對統計契約與避坑事項均已與使用者拍板定案，**嚴禁擅自簡化、篡改或憑空猜測**。凡標註 `[暫定]` 之項目，必須先完成實測或數據統計後方可鎖定；未標 `[暫定]` 者皆為 **Locked Spec（正式鎖定規格）**。

---

## 1. 使用者偏好、開發工作流與協作鐵律

1. **零猜測、有根據開發**：不接受拍腦袋自創演算法或簡陋回測器。所有核心模組對齊業界標準（`Nautilus Trader`、Triple-Barrier 三重屏障法）與原作者開源倉庫（`ChokepointPT/agent-rsi`、`HectorHHZ/llm-honing`）。針對 Nautilus 1.231.0（官網僅留 2.x 文件），所有 API 寫法一律以實機 `scripts/probe_env.py` 內省簽名與 Python `inspect` 結果為準。
2. **三階段環境流轉（Remote Devbox → 本地 Windows 驗證 → GCP 東京 24/7）**：
   * **階段一（Antigravity Remote Devbox 寫碼與跑單元測試）**：在線上版 Antigravity 的 **Linux remote devbox** 中使用 `uv` 建立 Python 3.13 環境，完成程式碼開發、單元測試並推送至 GitHub（`Alexloi4071/ScalableX-OPD-RSI`）。若 devbox 連 Binance 受地區 IP 封鎖，開發期以 Tardis 每月 1 號免費樣本＋Mock 測試驗證；`agent_bridge.py` 亦先以 Mock 單元測試驗證。
   * **階段二（先拉回本地 Windows 實跑驗證）**：拉取倉庫至使用者本地 **Windows 10/11 (64-bit) 原生 Python**，實測 `probe_env.py --test-codex-exec`（鎖定 `codex-cli 0.178.0` 確切旗標與中轉設定）、主網 WS 錄盤與 `ops/supervisor.py` Discord 一鍵批准自動重啟。
   * **階段三（穩定後遷移至 GCP 東京 Ubuntu）**：本地驗證穩定後，再原封不動遷移至 **GCP 東京機房（`asia-northeast1`）Ubuntu 24.04 LTS**（`e2-standard-2`，2 vCPU / 8 GB RAM / 100 GB Balanced SSD）進行 24/7 主網 L2 錄製與 `$1,000U` 影子盤試跑。
   * **90 天試用到期退路**：自第 1 天即建立 SQLite＋Parquet＋Git 私有庫一鍵備份腳本，確保 GCP `$300` 試用 90 天到期後可在 10 分鐘內遷移至平價 VPS。
3. **市場優先順序與第二階段美股／IBKR 擴展邊界**：
   * **第一階段（R9 決策門 — 2026-12-25 正式拍板「選項 A」）**：使用者明確核准採用 **Binance USDS-M `1x` 逐倉永續合約**（`OPTION_A_USDS_M_PERPETUAL_1X_ISOLATED`，已鎖定於 `config/risk_limits.yaml` `product_authorization`）。同時正式留檔確認：**`1x` 逐倉永續不等於現貨**，須承受 1h–8h 動態資金費率、標記價偏差與清算機制風險；唯換取較現貨低 5 倍之 Maker/Taker 費率與真實連環強平盤口。**真錢放行硬閘門**：在完成 R10 運維落地、自錄 14 日主網真實 L2、新實驗（`EXP-02`+）通過盲測與四道加量門檻、並驗證 `$20U` 金絲雀（40 筆／10 日）之前，`live_capital_unlocked` 維持 `false`，嚴禁投入真錢。
   * **第二階段（美股／期權 IBKR 保留邊界）**：底層選用 `Nautilus Trader` 是為了不把 Binance 結構寫死在策略外殼與治理層中，但**絕不把「深掛單接插針」策略搬去美股**（主流美股做市商極厚，深掛單接到通常只會是財報暴雷等逆向選擇），日後僅複用 **證據門＋記憶演化治理外殼＋Nautilus 引擎** 搭配中低頻策略。已核對之 IBKR Non-Pro 規則留檔備查：美股 L1 數據 `$4.50/月`＋OPRA 期權 `$1.50/月`（月佣金滿 `$20` 免除）、實時訂閱上限 100 條、歷史回測不走 IBKR（改用 `yfinance` / Finnhub / Databento / Polygon）、Gateway 每日重啟需配合 IBC Docker。
4. **控制面與自動化偏好**：
   * 採用 **Discord 私人伺服器**（4 頻道分類＋無狀態 Webhook 單向警報＋`discord.py` 互動指令與審批按鈕），不使用 Telegram。
   * **一鍵批准自動重啟**：在 Discord 點擊 `[批准合併並重啟]` 後，系統自動執行 `pytest`（必須 100% 通過）→ 合併 Git 分支 → 透過進程管家 `ops/supervisor.py` 優雅停機並自動重啟交易引擎（Windows 本地與 Linux `systemd` 雙相容）。
5. **Coding Agent 引擎與雙部署模式**：
   * 鎖定 **`codex-cli 0.178.0`**（嚴禁升至 `alpha` 版），走**中轉充費式 API**（中轉 provider / `base_url` 可能存於 `~/.codex/config.toml`）。
   * `rsi_core/agent_bridge.py` 同一抽象層同時支援：**方案 A（雙機分離：本地 Codex＋雲端交易）** 與 **方案 B（全雲端無頭 `codex exec`＋跨重啟硬預算熔斷）**。

---

## 2. 技術棧（Tech Stack）與環境鎖定

| 層級 | 選定技術與版本 | 關鍵細節與跨平台要求 |
| :--- | :--- | :--- |
| **Python 環境** | `Python 3.13`（`uv` 建立 `.venv`，鎖定 `>=3.13,<3.14`） | `pyproject.toml` 專案名維持 `nautilus-binance-rsi`，設 `[tool.uv] package = false` |
| **交易與回放引擎** | **`nautilus_trader == 1.231.0`**（精確鎖定 `==1.231.0`） | 鎖定 1.x 最終穩定版，不追 2.0.0rc。實機內省已確認：(1) `SimulatedExchange`/`OrderMatchingEngine` 位於 `nautilus_trader.backtest.engine`；(2) 無原生 funding 結算（`native_funding_settlement_supported=false`），由 `rollout_logger.py` 補扣；(3) 原生 `SandboxExecutionClient` 硬寫死 `FillModel()`（`prob_fill_on_limit=1.0`）/`LatencyModel(0)`/`queue_position=False`/`use_message_queue=False`，已透過 S6-5 選項 (ii) 落地：`run_backtest.py` 經真實 Nautilus `BacktestEngine`＋`NautilusReplayBridgeStrategy` 驅動共享 `ModeAExecutionSimulator`，`run_sandbox.py` 經 `SandboxNautilusRuntime`＋`StrictSandboxExecutionClient` 綁定做法 A 嚴格排隊／全鏈路 250ms 延遲（含決策延遲揭露）；(4) 無原生 Liquidation 符號。Windows 64-bit 精度最多 9 位小數（選幣器鎖死 `<= 8` 位） |
| **數據湖與分析** | `duckdb>=1.1.0`、`polars>=1.9.0`、`pyarrow>=17.0.0`、`numpy>=2.1.0` | Parquet（Zstd 壓縮）存於 `storage/catalog/`，每 5 分鐘落盤，自動保留 45 日 |
| **歷史冷啟動與 L2 錄製** | `Tardis.dev`（每月 1 號免費全量樣本）＋ `data.binance.vision` ＋ 自錄主網 WS | 不買付費 Tardis：開發期用 Tardis 免費 `book_snapshot_25` / `liquidations` 校準做法 A；`data.binance.vision` 的 `aggTrades` / `klines` 僅用於宏觀波動與插針分佈統計（**絕不把百分比彙總的 `bookDepth` 當成逐檔 L2**）。部署至非受限環境後第 0 天起自錄 7–14 天連續主網 L2 |
| **網路與非同步** | 標準 `asyncio`、`aiohttp>=3.10.0`、`websockets>=13.0`、`httpx>=0.27.0` | Windows 不支援 `uvloop`，全專案統一使用標準 `asyncio` 與 `pathlib.Path` |
| **控制與運維** | `discord.py>=2.4.0`、`pyyaml>=6.0.2`、`pydantic>=2.9.0`、`python-dotenv>=1.0.1`、`psutil>=6.0.0` | `pyproject.toml` 同步納入 `psutil`；內置跨平台純 Python 排程守護（`ops/scheduler.py`），不依賴 Windows 工作排程器或 Linux Cron |
| **證據門＋記憶演化大腦（Harness & Strategy Evolution × Evidence-Gated Memory Loop）** | 純 Python 標準庫（`math`、`statistics`、`random`、`json`、`hashlib`、`itertools`） | 移植 `agent-rsi`＋`llm-honing` 統計閘門與純 stdlib Deflated Sharpe Ratio（DSR），**零 GPU / PyTorch / 權重在線蒸餾（OPD）依賴**；`rsi_core/distill.py` 僅作為離線 OpenAI chat JSONL 匯出工具（無實時訓練消費者） |
| **AI 復盤與日報** | `codex-cli 0.178.0`（參考 `llm-honing/integrations/_shared/exp0/diagnose.py`） | 無頭呼叫採 `codex exec --json --output-schema ...`（只讀診斷/日報用 `--sandbox read-only`，寫分支補丁才用 `--sandbox workspace-write`）；**嚴禁無條件硬寫 `--ignore-user-config` / `--ignore-rules`**（以免抹除本地 `~/.codex/config.toml` 中轉設定），停用 MCP 與 config 隔離策略（如專案專屬純淨 `CODEX_HOME` 或顯式清空 MCP 覆寫）於 `config/settings.yaml` 可配置，待拉回本地 Windows 實測 `codex exec --help` 後鎖定確切參數 |
| **測試框架** | `pytest>=8.3.0`、`pytest-asyncio>=0.24.0`（`asyncio_mode = "auto"`） | 批准任何 PR 或重啟前必須 100% 通過 |

---

## 3. 完整資料夾結構與路徑硬切分規範

> **路徑統一鐵律（Git 版控 vs `.gitignore` 硬切分）**：
> * **`rsi_core/`（進 Git 版控）**：所有輕量文本治理檔案（`registry.json`、`PLAN.md`、`evidence/`、`memory/`、`memos/`、`postmortems/`、`commits.jsonl`、`infra_snap/`、`templates/`）。
> * **`storage/`（進 `.gitignore`）**：所有重型與本機運行數據（`catalog/` Parquet、`rollouts/` 原始 JSON、`state.db`、`logs/`、`phase1_probe_report.json`、`budget_summary.json`、`distill.jsonl`）。
> * **程式碼直接位於 `Alexloi4071/ScalableX-OPD-RSI` 根目錄**，不另套一層子目錄。

```text
ScalableX-OPD-RSI/                   # 倉庫根目錄（pyproject.toml name = "nautilus-binance-rsi"）
├── GEMINI.md                        # 本系統與開發規範（最高工程憲法）
├── PROGRESS.md                      # 專案進度、演算法細節、模組清冊與驗收標準
├── AGENTS.md                        # Codex CLI 最高憲法（三問復盤、禁止偷改門檻、唯讀 harness）
├── README.md                        # Remote Devbox、Windows 與 GCP Ubuntu 啟動/維運/遷移指南
├── pyproject.toml                   # uv + Python 3.13 + nautilus_trader==1.231.0 (package = false)
├── init_project.ps1                 # Windows PowerShell（UTF-8 BOM, CRLF）一鍵初始化與探測
├── init_project.sh                  # Linux / Remote Devbox / GCP 跨平台一鍵初始化與探測
├── .env.example                     # 15 個標準環境變數範本（嚴禁提交真實 .env）
├── .gitignore                       # 屏蔽 .env、storage/、.venv/、__pycache__/、*.db、*.parquet
│
├── config/
│   ├── settings.yaml                # 運行模式、做法 A 撮合、23h 重連、排程與 Codex 預算鎖
│   ├── risk_limits.yaml             # 不可繞過硬風控參數（對 Codex CLI 唯讀；live_capital_unlocked: false）
│   └── universe.yaml                # 動態選幣規則（成交額、波動率、精度 <= 8 位、15 隻目標）
│
├── scripts/
│   ├── probe_env.py                 # 五合一實機環境與 Nautilus 1.231 API 內省探測腳本
│   ├── verify_plan_blind.py         # 離線零連網重算 EXP-20261224-01 盲測證據包 SHA-256 與指標
│   └── backup_state.py              # SQLite + Parquet + Git 一鍵備份與安全還原（HMAC/SHA-256/白名單/鎖檢核）
│
├── rsi_core/                        # 【OPD × RSI 大腦與輕量文本治理區 — 進 Git 版控】
│   ├── __init__.py
│   ├── registry.py                  # 管理 rsi_core/registry.json（10 欄位契約、鎖定配對任務＋SHA-256 行校驗）
│   ├── statistics.py                # 1:1 移植 llm-honing：Waudby-Smith & Ramdas 投注信賴序列 + rounds_needed
│   ├── selectors.py                 # 1:1 移植 llm-honing：WinLoss / NoRegression(0.01) / PairedInterval
│   ├── judge.py                     # 統一配對判定閘門（四道加量門檻＋50% 桶覆蓋＋HMAC/digest 封簽）
│   ├── chain.py                     # commits.jsonl(fsync WAL) + 磁碟重算 hash + 兩階段原子回滾與反向分叉恢復
│   ├── rules.py                     # batch_from_one_release（綁策略/風控/risk_limits_hash/記憶快照與有限延遲）
│   ├── plan_verifier.py             # 零未來函數、SL-first 路徑敏感 1m K 線盲測核驗器
│   ├── whip.py                      # 07:40 純腳本鞭策（5 項硬檢查：逾期/3日無進展/未復盤/反算/零差異）
│   ├── postmortem.py                # 錯單三層歸因復盤（輸出至 rsi_core/postmortems/YYYY-MM-DD_{task}.md）
│   ├── memory.py                    # 檔案型記憶（rsi_core/memory/{name}.md + frontmatter + INDEX.md）
│   ├── distill.py                   # 導出 OpenAI chat 格式訓練樣本（密鑰脫敏，輸出至 storage/distill.jsonl）
│   ├── diagnosis.py                 # 嚴格 JSON Schema(含 uncertain) + 跨進程鎖與原子預算預留熔斷
│   ├── agent_bridge.py              # codex exec --json --output-schema（env 白名單＋真分支沙盒＋輸出上限）
│   ├── infra_watch.py               # 每日抓取並 diff Binance USDS-M Changelog（保留舊快照防覆寫吃差異）
│   ├── reef_client.py               # 23 行可選 Reef 客戶端（無 REEF_URL 時空轉 no-op，含 URL 校驗）
│   ├── registry.json                # [Git 版控] 實驗登記表（永久保留失敗實驗）
│   ├── PLAN.md                      # [Git 版控] EXP-20261224-01 盲測誠實核驗與後續迭代契約
│   ├── commits.jsonl                # [Git 版控] 不可變發布/回滾 WAL（flush + os.fsync）
│   ├── evidence/                    # [Git 版控] EXP-20261224-01 離線可重算盲測證據包（.csv.gz + manifest.json）
│   ├── memory/                      # [Git 版控] {name}.md + INDEX.md
│   ├── memos/                       # [Git 版控] YYYY-MM-DD.md（whip 輸出＋本地逐行溯源審計日報）
│   ├── postmortems/                 # [Git 版控] YYYY-MM-DD_{task}.md
│   ├── infra_snap/                  # [Git 版控] Binance Changelog 歷史快照與 diff
│   └── templates/
│       └── PLAN.md                  # [Git 版控] 事前研究計劃書標準模板（含四道門檻與防未來函數自查）
│
├── trading/                         # 【Nautilus Trader 核心交易、數據與硬風控層】
│   ├── __init__.py
│   ├── data/
│   │   ├── __init__.py
│   │   ├── universe_selector.py     # 每日 UTC 00:05 動態選幣（15 隻目標山寨幣；快取過期 fail-closed）
│   │   ├── funding_tracker.py       # /fapi/v1/fundingInfo（僅覆蓋異動幣，其餘預設 8h）+ @markPrice 追蹤
│   │   ├── live_recorder.py         # 主網 WS 24/7 錄製（/public/stream + /market/stream、23h 雙連線排空交接）
│   │   └── hist_downloader.py       # Tardis 每月 1 號免費 L2 + data.binance.vision 宏觀統計（含 checksum 記錄）
│   ├── execution/
│   │   ├── __init__.py
│   │   └── mode_a_simulator.py      # 做法 A 共享撮合模擬器（L2 排隊/部分成交/全鏈路 250ms/單筆不重用/尾段 MTM）
│   ├── strategies/
│   │   ├── __init__.py
│   │   ├── base_strategy.py         # 統一策略基類（回測與影子實盤共用，強制過 Harness、FSM 與單調序號）
│   │   ├── deep_bid_strategy.py     # V1 策略：強平脈衝＋aggTrade/深度補強＋動態 ATR 深掛＋三重屏障
│   │   └── strategy_config.py       # 策略可調參數（pydantic，與硬風控物理隔離）
│   ├── harness/                     # 【Codex CLI 唯讀硬風控層 — Immutable Harness】
│   │   ├── __init__.py
│   │   ├── kelly_guard.py           # 無量綱 1/4 凱利（封頂 $80U / 金絲雀 $20U）+ 03:10 單向升倉棘輪
│   │   ├── correlation_guard.py     # 最多 3 隻幣、總曝險 <= $250U（持久預留）、BTC 急跌冷卻 30m、日虧 -$30U 熔斷
│   │   ├── order_guard.py           # 強制 1x 逐倉、ExecutionMode 真錢硬鎖、實時交易所模式驗證與一次性意圖 token
│   │   └── rollout_logger.py        # Append-Only SQLite + Rollout JSON、動態 Funding 補扣、1.0R 分桶與 exit_ts_utc 歸桶
│   └── nodes/
│       ├── __init__.py
│       ├── run_sandbox.py           # 主網真實 L2 + SandboxNautilusRuntime / StrictSandboxExecutionClient（做法 A）
│       ├── run_backtest.py          # 經真實 Nautilus BacktestEngine + NautilusReplayBridgeStrategy 執行做法 A 離線回放
│       └── run_testnet_check.py     # 臨轉真錢前 1 日驗收：Testnet 1x 逐倉/GTX 拒單/撤單//kill（鎖定 testnet host）
│
├── ops/                             # 【運維、緊急撤單平倉、自動重啟管家與 Discord 控制面】
│   ├── __init__.py
│   ├── emergency.py                 # 統一緊急控制（pause/kill/reconcile/REST 撤單平倉與失敗紅燈）
│   ├── supervisor.py                # 跨平台進程管家（單一引擎鎖、commit-SHA 綁定、合併後 pytest 才提交重啟）
│   ├── watchdog.py                  # 獨立心跳監控（30s 超時 / WS 斷線 / 日虧熔斷 → 撤單平倉 + Webhook 警報）
│   ├── notifier_discord.py          # Discord 4 頻道 Webhook 推送 + discord.py Bot（指令 + 一次性 nonce 審批按鈕）
│   ├── scheduler.py                 # 跨平台純 Python 排程守護（例外隔離、持久去重、補跑與並發鎖）
│   └── systemd/                     # 5 份加固 systemd 服務檔 + polkit 最小權限規則範本（GCP 實機待測）
│
├── jobs/                            # 【每日定時任務】
│   ├── __init__.py
│   ├── job_0310_recalc_size.py      # 03:10 結算昨日權益、核驗真實四道門檻並更新當日 1/4 凱利上限
│   ├── job_0740_nudge.py            # 07:40 執行 whip.py 產出 rsi_core/memos/YYYY-MM-DD.md 並發異常警報
│   ├── job_0753_daily_report.py     # 07:53 喚醒 Codex CLI 產出雙版日報（Discord 一頁版 + 本地溯源版）
│   ├── job_bad_rollout_review.py    # 每 5 分鐘掃 Bad 桶（虧超 -$0.50U）自動觸發結構化三層歸因復盤（含 invalid 隔離）
│   └── job_infra_watch.py           # 08:05 執行 Binance Changelog 監控並推送差異
│
├── tests/                           # 【防回歸與對抗單元測試】
│   ├── test_kelly_ratchet.py        # 基礎單元測試（kelly/correlation/paired_gate/chain/budget/bridge/rollout/funding/live_recorder/ops/whip）
│   ├── test_r1_*.py .. test_r10_*.py # R1–R10 審計修復對抗測試
│   └── test_s1_*.py .. test_s8_*.py  # S1–S8 二次修復規格對抗與錨點測試
│
└── storage/                         # 【重型與本機運行數據區 — 進 .gitignore；Windows 須加防毒排除】
    ├── catalog/                     # Nautilus Trader ParquetDataCatalog（Zstd，保留 45 日）
    ├── rollouts/                    # YYYY-MM-DD/{rollout_id}.json
    ├── logs/                        # 運行日誌、心跳檔、引擎 PID 鎖、scheduler 狀態
    ├── phase1_probe_report.json     # scripts/probe_env.py 輸出
    ├── budget_summary.json          # Codex 跨重啟 Token/呼叫次數硬熔斷帳本
    ├── distill.jsonl                # distill.py 導出的 OpenAI chat 訓練樣本
    └── state.db                     # SQLite 主帳本（WAL + synchronous=FULL 模式）
```

---

## 4. 已鎖定的核心配置參數（`config/*.yaml` 與 `.env.example`）

> 註：下述金絲雀門檻（40 筆 / 10 天）、UTC+8 排程（03:10 / 07:40 / 07:53）、1/4 凱利、單筆/總曝險與 `1R = $0.50U` 等數值皆為**前期設計鎖定之正式規格（Locked Spec）**，非 `[暫定]`。至於 **策略進出場具體閾值（掛單深度 $k \times \text{ATR}$、三重屏障止盈/止損/TTL 確切值）**：首版基準 `EXP-20261224-01` 已於離線 1m K 線盲測誠實判定為 **`rejected_on_kline_blind_screen`**（詳見 `rsi_core/PLAN.md` 與 `rsi_core/registry.json`），因此**實盤候選策略閾值（`EXP-02`+）仍維持 `[暫定]`**，須待 14 日自錄主網真實 L2 錄製完成、事前登記盲測並通過四道門檻後方可鎖定。

### 4.1 撮合、排程與預算配置（`config/settings.yaml`）

* **做法 A 嚴格撮合（零樂觀偏差）**：`fill_mode: "strict_l2_queue_or_trade_through"`，`prob_fill_on_limit: 0.0`（買賣雙邊統一嚴格 L2 排隊 / 穿價：買單需成交價 $< P$、賣單需成交價 $> P$，成交價皆為掛單限價 $P$）。
* **成本與延遲**：單程延遲注入 `250 ms`；Maker 費 `0.02%`、Taker 費 `0.05%`（可由唯讀 API 自動覆寫）；止損/強平額外懲罰滑點 `0.07%`；資金費率採 `dynamic_per_symbol`（`/fapi/v1/fundingInfo` 僅覆蓋異動幣種，其餘一律預設 `8h`，並以 `@markPrice` 的 `nextFundingTime` 動態校正；若 Nautilus 1.231 無原生 `FundingSettlement`，由 `rollout_logger.py` 動態補扣）。
* **數據錄製與雙連線換手**：強制 `23` 小時無縫雙連線滾動重連（開新 WS → 確認收到數據 → 關閉舊 WS，避開 Binance 24h 強制斷線；並遵守 3 分鐘 ping / 10 分鐘 pong、單連線每秒 $\le 10$ 條上行訊息、最多 1024 stream 限制）；每 `300` 秒批量 Zstd 壓縮落盤；保留 `45` 日。
* **排程（UTC+8，前期設計鎖定）**：`00:05 UTC` 選幣、`03:10 CST` 凱利重算、`07:40 CST` `whip.py` 鞭策、`07:53 CST` Codex 雙版日報、`08:05 CST` `infra_watch.py`。
* **配對時間桶預設值（Locked Spec）**：`bucket_hours: 6`（可配置；預設 UTC `00/06/12/18` 不重疊 6 小時全組合時間桶，每日 4 桶 `YYYY-MM-DD_B0..B3`，14 天即提供 56 個獨立樣本）。
* **Codex CLI 無頭呼叫與預算熔斷（Locked Spec）**：
  * 美元成本一律記為 `"unrecorded"`（中轉無固定計價表）。
  * 預算硬熔斷改以雙指標跨重啟控管：**`max_daily_tokens: 300000`** ＋ **`max_daily_calls: 10`**，`max_schema_retries: 1`。
  * 呼叫方式參照 `llm-honing/integrations/_shared/exp0/diagnose.py`（`codex exec --json --output-schema <schema.json>`，只讀診斷/日報用 `--sandbox read-only`，寫分支補丁用 `--sandbox workspace-write`），由 NDJSON 的 `turn.completed` 事件讀取 token 用量；每次輸出必過本地 JSON Schema 驗證（失敗帶錯因重試 1 次，再失敗判 `invalid`）。
  * **不可打斷本地中轉設定**：嚴禁無條件硬寫 `--ignore-user-config` / `--ignore-rules`（避免抹除 `~/.codex/config.toml` 中轉設定）；停用 MCP（避開 `openai/codex#15451`）與 config 隔離策略（如專案專屬純淨 `CODEX_HOME` 或顯式清空 MCP 覆寫）做成 `config/settings.yaml` 可配置項，並於拉回本地 Windows 實測 `codex exec --help` 後鎖定確切參數。
* **Discord 4 頻道**：`#日報-daily-report`、`#警報與熔斷-alerts`、`#成交與復盤-rollouts`、`#平台變更-infra-watch`。

### 4.2 不可繞過硬風控參數（`config/risk_limits.yaml`，對 Codex CLI 唯讀；並於程式碼硬編碼上限）

* **2026-12-27 拍板硬編碼上限（防 YAML 竄改）**：以下 Alex 核准之原值上限已同步硬編碼於 `KellyLimits.__post_init__` 與 `CorrelationLimits.__post_init__`（任何 YAML 設定超過硬上限時**直接拒絕啟動**）：`$20U` 金絲雀 / `$80U` 凱利單筆封頂 / `0.25` 凱利分數 / `3` 隻同時持倉 / `$250U` 總名義曝險 / `-$30U` 單日虧損熔斷 / `1R = $0.50U`。
* **帳戶模式**：初始模擬權益 `$1,000.0 USDT`，強制 `1x` 槓桿 + `ISOLATED`（逐倉）。
* **金絲雀門檻（前期設計鎖定）**：單筆限 `$20.0 USDT`（`2%`），必須跑滿 **`40` 筆真實成交（實盤模式下強制驗證 `execution_mode IN ('live_canary', 'live_production')`，嚴禁以 sandbox 紙單灌水）且橫跨至少 `10` 個不同交易日** 並通過真實簽章之四道門檻，方解鎖凱利加倉。
* **1/4 凱利與單向棘輪（前期設計鎖定）**：`kelly_fraction: 0.25`，單筆硬封頂 `$80.0 USDT`（`8%`）；僅 `03:00–03:59 (UTC+8)` 允許升倉，盤中只降不升。
* **防相關性共振鎖**：同時最多持倉 `3` 隻山寨幣；全帳總名義曝險上限 `$250.0 USDT`（`25%`）。
* **BTC 大盤急跌熔斷**：`BTCUSDT` 5 分鐘跌幅 $> 2.0\%$ 或 15 分鐘跌幅 $> 3.5\%$ → 立即撤銷所有未成交深掛買單並冷卻 `30` 分鐘。
* **永續尾險與強平流隔離**：`!forceOrder@arr` 嚴格過濾僅收 USDS-M（`st == 1` 且排除 Coin-M `_` 合約）；`funding_tracker.py` 支援官方公開 `GET /fapi/v1/symbolAdlRisk` 與 Mark/Last 價差監控（ADL=`high` 或價差超 `1%` 阻擋新倉）。
* **復盤紅線與雙尺度映射（防時間桶截斷，Locked Spec）**：
  * **單筆快圈復盤尺度**：預設硬止損 `2.5%` → `loss_unit_r_usdt = 0.50`（`1R = $0.50 USDT`）；`bad_rollout_threshold_r = 1.0`（單筆淨虧損 `> $0.50 USDT` 即進 Bad 桶強制當日復盤）；單筆診斷映射尺度 `judge_single_scale_usdt = 1.00`（`2.0 × 1R`，刻意異於 `agent-rsi` demo 原版之 `4 × LOSS_UNIT`）。
  * **時間桶配對尺度（進 `PairedIntervalSelector`）**：獨立拆分為 **`judge_bucket_scale_usdt = 3.00`**（對應 `max_concurrent_positions=3 × 2R`，防止全組合 6h 時間桶加總多筆交易後因超出 `±$1.00` 被截斷至 `0.0` / `1.0` 導致尾端大虧失明），並保留於 `rsi_core/PLAN.md` 評分前依樣本分佈鎖死調整之介面。
* **單日虧損熔斷（Kill Switch）**：當日已實現＋未實現虧損達 `-$30.0 USDT`（`-3%`）→ 全帳平倉撤單、鎖死至翌日 `08:00 (UTC+8)`；Watchdog 心跳超時 `30` 秒觸發警報。

### 4.3 動態選幣基準（`config/universe.yaml`）

* 每日 `00:05 UTC` 掃描 Binance USDS-M 永續合約（`USDT`、`PERPETUAL`、`TRADING`）。
* 24h 成交額介於 `$20,000,000` 至 `$300,000,000 USDT`；7 日已實現波動率前 `30%`；最多選 `15` 隻。
* 強制過濾：`pricePrecision <= 8` 且 `quantityPrecision <= 8`（Windows 64-bit 精度護欄）；剔除 `BTCUSDT`、`ETHUSDT`、`BNBUSDT` 與穩定幣對；強制監控 `BTCUSDT` 作為大盤熔斷風向標（不交易）。

### 4.4 環境變數契約（`.env.example` 全部 15 個鍵名，嚴禁改名或外洩）

1. Binance（4 個）：`BINANCE_API_KEY`、`BINANCE_API_SECRET`、`BINANCE_KEY_TYPE`（`HMAC`）、`BINANCE_PROXY_URL`（選填，本地/東京直連留空）。
2. Codex / 中轉覆寫（3 個，預設註解）：`OPENAI_BASE_URL`、`OPENAI_API_KEY`、`CODEX_MODEL`。
3. Discord 控制與通知（7 個）：`DISCORD_BOT_TOKEN`、`DISCORD_GUILD_ID`、`DISCORD_ADMIN_USER_ID`、`DISCORD_WEBHOOK_DAILY`、`DISCORD_WEBHOOK_ALERTS`、`DISCORD_WEBHOOK_ROLLOUTS`、`DISCORD_WEBHOOK_INFRA`。
4. 可選記分板（1 個）：`REEF_URL`（前期留空，觸發 `reef_client.py` no-op）。

---

## 5. 命名、狀態機與時區規範

* **Python 檔案 / 函數 / 變數**：`snake_case`（如 `kelly_guard.py`、`compute_allowed_size`）。
* **Python 類別**：`PascalCase`（如 `HarnessGuard`、`DeepBidStrategy`）。
* **常數 / 環境變數**：`UPPER_SNAKE_CASE`（如 `MAX_BET`、`BINANCE_PROXY_URL`）。
* **日期分區、實驗 ID 與時間桶 ID**：`YYYY-MM-DD`、`EXP-YYYYMMDD-NN`、預設 6h 時間桶 `YYYY-MM-DD_B{0..3}`（UTC `00/06/12/18`；可配置）。
* **時區**：交易日、日報與每日排程統一為 **UTC+8（`Asia/Macau` / CST）**；交易所原始時間戳、時間桶邊界與選幣排程以 **UTC** 儲存並於欄位名明確標註 `_utc` 或 `_cst`。
* **訂單與持倉有限狀態機（FSM）**：
  `IDLE → PLACING → RESTING → (CANCELING → IDLE | ERROR_RETRY | IN_POSITION → CLOSING → CLOSED)`
  * `CLOSED` 終止原因僅限四類：`TAKE_PROFIT`（Maker 止盈）、`HARD_STOP`（Market IOC 止損）、`TTL_FLATTEN`（時間結算鐘強制平倉）、`KILL_SWITCH`（日虧或 `/kill` 強制平倉）。
  * 每次狀態轉換同步寫入 SQLite WAL；進程異常重啟須在 **3 秒內** 恢復未平倉位的止損線與 TTL 倒數，並搭配 **10 秒 REST 對帳守護**（Sandbox 核對本地狀態；Testnet/實盤核對 `/fapi/v2/positionRisk`）消滅幽靈裸倉。

---

## 6. 資料庫與持久化檔案契約

### 6.1 SQLite 主帳本（`storage/state.db`，必須啟用 `PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;`）

```sql
CREATE TABLE IF NOT EXISTS account_state (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    equity_usdt REAL NOT NULL,
    allowed_order_cap_usdt REAL NOT NULL,
    daily_realized_pnl REAL NOT NULL DEFAULT 0.0,
    daily_kill_switch_locked INTEGER NOT NULL DEFAULT 0,
    lock_until_cst TEXT,
    canary_unlocked INTEGER NOT NULL DEFAULT 0,
    capital_stage TEXT NOT NULL DEFAULT 'SHADOW_PAPER'
);

CREATE TABLE IF NOT EXISTS positions (
    rollout_id TEXT PRIMARY KEY,
    symbol TEXT NOT NULL,
    state TEXT NOT NULL,               -- IDLE/PLACING/RESTING/CANCELING/ERROR_RETRY/IN_POSITION/CLOSING/CLOSED
    side TEXT NOT NULL,                -- BUY
    entry_price REAL,
    qty REAL,
    notional_usdt REAL,
    tp_price REAL,
    sl_price REAL,
    opened_ts_utc TEXT,
    ttl_deadline_utc TEXT,
    strategy_version TEXT NOT NULL,
    harness_hash TEXT NOT NULL,
    memory_hash TEXT NOT NULL,
    updated_ts_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rollouts (
    rollout_id TEXT PRIMARY KEY,
    trade_date_cst TEXT NOT NULL,
    trade_date_utc TEXT NOT NULL,
    bucket_window_id TEXT NOT NULL,    -- 6h/8h 不重疊全組合時間桶 ID（主配對單位）
    bucket_attribution_rule TEXT NOT NULL DEFAULT 'exit_ts_utc',
    symbol TEXT NOT NULL,
    side TEXT NOT NULL DEFAULT 'BUY',
    entry_price REAL,
    exit_price REAL,
    qty REAL,
    entry_ts_utc TEXT NOT NULL,
    exit_ts_utc TEXT NOT NULL,
    exit_reason TEXT NOT NULL,         -- TAKE_PROFIT / HARD_STOP / TTL_FLATTEN / KILL_SWITCH
    notional_usdt REAL,
    gross_pnl_usdt REAL NOT NULL,
    fee_usdt REAL NOT NULL,
    funding_usdt REAL NOT NULL,
    funding_interval_hours INTEGER NOT NULL DEFAULT 8,
    funding_source TEXT NOT NULL DEFAULT '',
    net_pnl_usdt REAL NOT NULL,
    return_pct REAL,
    r_multiple REAL NOT NULL,          -- net_pnl_usdt / 0.50
    bucket TEXT NOT NULL,              -- good | bad (net_pnl_usdt < -0.50)
    reviewed INTEGER NOT NULL DEFAULT 0,
    review_attempts INTEGER NOT NULL DEFAULT 0,
    last_review_attempt_utc TEXT,
    strategy_version TEXT NOT NULL,
    harness_hash TEXT NOT NULL,
    memory_hash TEXT NOT NULL,
    risk_limits_hash TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS funding_intervals (
    symbol TEXT PRIMARY KEY,
    funding_interval_hours INTEGER NOT NULL DEFAULT 8, -- 1, 2, 4, 8（未出現在 /fundingInfo 者預設 8h）
    last_funding_rate REAL,
    next_funding_time_ms INTEGER,
    rate_event_ts_ms INTEGER,
    is_override INTEGER NOT NULL DEFAULT 0,
    interval_source TEXT NOT NULL DEFAULT 'default_8h',
    updated_ts_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reconcile_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    drift_detected INTEGER NOT NULL,
    detail_json TEXT
);

-- 輔助風控、並發預留、單調序號與日損益帳本表（R3/S5/S6 補齊）：
CREATE TABLE IF NOT EXISTS rollout_id_seq (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS control_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    paused INTEGER NOT NULL DEFAULT 0,
    btc_cooldown_until_utc TEXT,
    updated_ts_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exposure_reservations (
    reservation_id TEXT PRIMARY KEY,
    symbol TEXT NOT NULL,
    reserved_notional_usdt REAL NOT NULL,
    initial_notional_usdt REAL NOT NULL,
    filled_notional_usdt REAL NOT NULL DEFAULT 0.0,
    state TEXT NOT NULL DEFAULT 'PENDING',
    created_ts_utc TEXT NOT NULL,
    expires_at_utc TEXT NOT NULL,
    updated_ts_utc TEXT NOT NULL,
    release_reason TEXT
);

CREATE TABLE IF NOT EXISTS exposure_reservation_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    reservation_id TEXT NOT NULL,
    symbol TEXT NOT NULL,
    event_type TEXT NOT NULL,
    delta_notional_usdt REAL NOT NULL,
    remaining_notional_usdt REAL NOT NULL,
    reason TEXT NOT NULL,
    ts_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS daily_realized_pnl_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    trade_date_cst TEXT NOT NULL,
    ts_utc TEXT NOT NULL,
    pnl_usdt REAL NOT NULL,
    source TEXT NOT NULL,
    reference_id TEXT,
    cumulative_daily_pnl_usdt REAL NOT NULL
);
```

### 6.2 輕量文本治理檔案契約（存於 `rsi_core/`，進 Git 版控）

* **`rsi_core/registry.json`**（對齊 `agent-rsi` 10 欄位契約＋配對任務鎖）：
  `[{"id", "change", "method", "prediction", "gate", "worst_case", "judge_by", "added", "progress": [], "verdict", "paired_tasks": []}]`
  * 前 7 欄建立時強制必填；失敗實驗永久保留不刪；`paired_tasks` 於評分前即鎖死不重疊 6h/8h 時間桶數量與順序。
* **`rsi_core/commits.jsonl`**（借 `llm-honing/chain.py` 概念改寫）：
  每行不可變 JSON：`{"release_id", "parent_id", "action": "publish|reject|rollback", "strategy_version", "harness_hash", "risk_limits_hash", "memory_hash", "ts_utc"}`。
  * 寫入必須 `flush()` + `os.fsync()` 才更新 head；強制校驗 `candidate.parent_id == incumbent.release_id`。
  * **重要註記**：上游 `llm-honing/chain.py` 明確標註「從記錄檔恢復鏈條尚未實作（not implemented yet）」，且 release 型別綁定 ML 權重（checkpoint / safetensors）。我們**自寫啟動恢復邏輯**，並將 release 概念改綁為「策略程式碼＋風控設定＋記憶快照」整體原子回滾（Joint Rollback）。
* **`rsi_core/memory/{name}.md` 與 `rsi_core/memory/INDEX.md`**：
  YAML frontmatter（`name`, `type: feedback`）＋規則本體＋`**Why:**`＋`**How to apply:**`；同步更新 `INDEX.md`。
* **`rsi_core/postmortems/YYYY-MM-DD_{task}.md`**：
  包含單選歸因 Checkbox（`[x] algorithm` / `[ ] model` / `[ ] harness` / `[ ] uncertain`）、訂單與微觀結構證據、SHA-256 校驗碼與行動項。當 `diagnosis.py` 回傳 `uncertain` 時，標記 `[x] uncertain` 並自動列入 `07:53` Discord 一頁決策日報待人工檢視，**絕不自動改動策略、風控或記憶**。
* **`rsi_core/memos/YYYY-MM-DD.md`** 與溯源審計日報：
  07:40 `whip.py` 備忘錄與 07:53 本地逐行溯源審計版日報（含每筆訂單 ID、強平時間戳、掛單深度、滑價、資金費率與公式拆解）。

### 6.3 運行期本機檔案契約（存於 `storage/`，進 `.gitignore`）

* **`storage/budget_summary.json`**：
  `{"date_cst": "YYYY-MM-DD", "total_calls": 0, "total_tokens": 0, "total_usd": "unrecorded", "unrecorded_retries": 0}`（跨重啟持久化；達 `max_daily_tokens = 300000` 或 `max_daily_calls = 10` 立即拒呼）。
* **`storage/distill.jsonl`**：標準 OpenAI chat 格式（`{"messages": [{"role": "user", ...}, {"role": "assistant", ...}]}`），由 `rsi_core/distill.py` 掃描 `rsi_core/memory/*.md` 與 `rsi_core/postmortems/*.md` 產出。

---

## 7. 絕對不能違反的 14 條限制條件與已避開的坑

1. **嚴禁使用 Binance Testnet 行情跑策略或復盤**：Testnet 盤口與強平流皆為假數據。開發期用 Tardis 每月 1 號免費全量樣本＋Mock；實時行情 100% 直連主網公開 WS（先本地 Windows 驗證、再 GCP 東京 24/7），在 `SandboxExecutionClient` 跑 `$1,000 USDT` 影子盤。Testnet 僅限臨轉真錢前 1 日驗收 API 行為。
2. **密鑰安全紅線**：絕不把任何真實 API Key、Secret、QR Code 或 Discord Token 貼入對話或提交至 Git（先前 QR Code 曝光之 Key 已撤銷）。主網 API Key 僅勾選「啟用讀取」（HMAC-SHA256），嚴禁勾選交易、提領與萬向劃轉。
3. **軟讀硬算（Soft Read, Hard Compute）**：所有 PnL、手續費、動態 Funding、1/4 凱利、四道門檻、反算核對與統計檢驗 100% 由確定性 Python 計算輸出 JSON，嚴禁 LLM 自行加減乘除。
4. **不可繞過硬風控（Immutable Harness）**：`trading/harness/` 與 `config/risk_limits.yaml` 對 Codex CLI 唯讀；任何修改必須走 Git 分支＋`pytest` 全過＋Discord 人工按下 `[批准合併並重啟]`。
5. **做法 A 嚴格撮合**：買賣雙邊統一嚴格 L2 排隊 / 穿價（`prob_fill_on_limit: 0.0`），嚴禁改回「摸到即成交」造成逆向選擇樂觀偏差。
6. **動態 Funding 週期與預設 8h 規則**：`/fapi/v1/fundingInfo` **僅回傳異動幣種**，未出現幣種必須預設 `8h`，並以 `@markPrice` 的 `nextFundingTime` 動態校正（1h/2h/4h/8h）。
7. **強平訊號不可單靠 `!forceOrder@arr`**：Binance `!forceOrder@arr` 每幣每 1000ms 只推送最大一筆強平快照，必須搭配 `@aggTrade` 主動賣盤量能與 L2 盤口深度突降作為補強訊號。
8. **修補 `agent-rsi/rsi/judge.py` 原版漏洞、配對獨立性與防尺度截斷**：
   * 原版 `judge.py` 內部未檢查「最差單筆不更差」與「最差單日不更差」（僅散落在 `templates/PLAN.md` 與 `run_demo.py`）；`rsi_core/judge.py` 必須強制內建全部四道門檻＋前後兩半各自為正。
   * 主配對單位鎖定預設 **6h 不重疊全組合時間桶**（`bucket_hours: 6`，UTC `00/06/12/18`，14 天即 56 個獨立樣本），任務數與順序須於評分前寫死於 `rsi_core/registry.json`，且獨立採用 `judge_bucket_scale_usdt = 3.00`（防止多筆加總後被單筆 `$1.00` 尺度截斷失明）。
9. **防跨版本數據污染與反過擬合紅線**：
   * 強制執行 `batch_from_one_release`（嚴禁混合不同 `strategy_version` / `harness_hash` / `memory_hash` 的 Rollout）。
   * 事前 `PLAN.md` 必設 **前 70% 探索 / 後 30% 盲測**、**前後兩半各自為正（Split-half positive）**、**回放延遲 $\ge$ 真實延遲**；實驗開始後門檻只能收緊、嚴禁放寬。
10. **Codex 無頭呼叫安全、MCP 禁令與不打斷中轉設定**：嚴禁於 `codex exec` 掛載任何 MCP Server（避開 `openai/codex#15451`），但**嚴禁無條件硬寫 `--ignore-user-config` / `--ignore-rules`** 以免抹除本地 `~/.codex/config.toml` 中轉設定（隔離與停用 MCP 旗標由 `config/settings.yaml` 控制並於本地實測 `codex exec --help` 鎖定）；每次輸出必過本地 JSON Schema 驗證（含 `uncertain` 棄權→僅列日報待人工檢視絕不自動改動、`forbidden_terms` 檢查與 `prompt`/`schema`/`input` SHA-256 留痕；最多重試 1 次，否則標 `invalid`）。
11. **中轉預算跨重啟硬熔斷**：每次呼叫 `codex exec` 前必檢 `storage/budget_summary.json`；美元記為 `"unrecorded"`，觸及 `max_daily_tokens = 300000` 或 `max_daily_calls = 10` 立即拒呼，失敗重試亦計入消耗。
12. **跨平台避坑（Windows ＋ Linux Devbox）**：
    * Windows 須將 `storage/` 加入防毒排除清單；選幣器硬過濾精度 $> 8$ 位；`init_project.ps1` 強制 UTF-8 BOM + CRLF；全專案禁用 `uvloop` 與系統 Cron。
    * `data.binance.vision` 的 `bookDepth` 是百分比彙總，嚴禁誤當逐檔 L2 餵進做法 A。
13. **GCP 上雲地區禁令**：嚴禁選美國機房（Binance 封鎖美國 IP）；首選 `asia-northeast1`（東京，延遲 1–5 ms），次選 `asia-east1`（台灣）。
14. **前期不架設 Reef 伺服器**：`reef-main` 官方警告 `main` 分支正值 `control plane + workers` 大重構且強制要求 `git-lfs`，僅保留原版 **23 行** `rsi_core/reef_client.py`（無 `REEF_URL` 時空轉，日後可選接免 GPU 之 `gepa`/`meta_harness`/`ace`/`reasoning_bank`）。
