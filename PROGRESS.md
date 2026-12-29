# PROGRESS.md — 專案進度與上下文（nautilus-binance-rsi）

> 本文件與 [GEMINI.md](./GEMINI.md) 配套使用，記錄本專案的完整演算法設計、三個參考開源倉庫的精確拆解邊界、全模組職責清冊、開發順序、三階段測試路線與 A–F 類驗收標準。

---

## 1. 專案最終目標、背景溯源與參考倉庫拆解定案

本專案借鑑 ScalableX（YouTube 影片《AI 智能体替我量化交易 50 天：+\$5,136》＋《AI 報稅規劃工具》）的治理由來，落地為純 CPU 的 **證據門＋記憶演化迴路（Harness & Strategy Evolution × Evidence-Gated Memory Loop）**（2026-12-27 經 Alex 拍板更名定案：**本系統無 GPU／無權重在線蒸餾 OPD 訓練**，`rsi_core/distill.py` 僅為離線 OpenAI chat JSONL 資料匯出工具），並從原版 Kalshi 電競二元合約，有根據地遷移至 **Binance USDS-M 永續合約**：

* **原影片已核實基準**：Kalshi 電競市場，2026-10-26 → 12-14，65,270 張合約，扣費後 `+$5,136`，38 天賺 / 12 天虧，最差單日 `-$242`，最好單日 `+$529`；核心工作流為「rollout → 對的 rollout 歸到 algorithm → 錯的 rollout 歸到 model + harness → 未來函數防護與 registry」。
* **工程底層**：採用 **`Nautilus Trader 1.231.0`** 統一引擎，達成「離線回放、主網 L2 影子模擬盤、日後真錢實盤（及第二階段美股 IBKR 中低頻策略）100% 共用同一份策略與治理框架」。
* **三個開源倉庫的精確「一取、一拆（含改寫邊界）、一棄」定案**：
  1. **必取 `ChokepointPT/agent-rsi`（MIT，全 14 檔 339 行）**：
     * 沿用 `registry.json`（10 欄位契約＋擴充 append-only `trials_count`）、`templates/PLAN.md`（四道門檻＋前後兩半為正＋延遲 $\ge$ 真實）、`whip.py`（3 項基礎檢查＋我們補強的反算與零差異）、`postmortem.py`（單選三層歸因）、`memory/{name}.md`（YAML frontmatter + `Why` + `How to apply`）＋`INDEX.md`、`distill.py`（僅離線 OpenAI chat JSONL 匯出工具，無訓練消費者）、`infra_watch.py`（改盯 Binance USDS-M Changelog）、`reef_client.py`（**實際 23 行**，無 `REEF_URL` 時 no-op）。
     * **已識別並強制修補之差異／漏洞**：
       * 原版 `judge.py` 內部未實作「最差單筆不更差」與「最差單日不更差」（只寫在 `templates/PLAN.md` 與外部 `run_demo.py`）→ 我們在 `rsi_core/judge.py` 強制統一封裝。
       * 原版 `run_demo.py` 使用 `scale = 4 × LOSS_UNIT` → 本專案刻意改鎖 **`scale = 2.0 × 1R = $1.00U`**。
  2. **拆解 `HectorHHZ/llm-honing`（只抽純標準庫精華，不裝遊戲環境與 GPU 後端）**：
     * **可 1:1 原樣移植**：`honing/release/statistics.py`（另新增純 stdlib Bailey & López de Prado 2014 `compute_deflated_sharpe_ratio`）與 `selectors.py`（僅依賴 `honing.core` 4 個小型別，零外部依賴）。
     * **必須借概念改寫／補寫（不可直接 1:1 搬運）**：
       * `chain.py`：保留 `flush() + os.fsync()` WAL 與 `parent_id == incumbent.release_id` 校驗；但**上游 docstring 明文註明「從記錄檔恢復鏈條尚未實作（not implemented yet）」**，且 release 型別綁死 ML 權重（checkpoint / safetensors / ArchitectureSpec）→ **由我們自寫啟動恢復邏輯，並將 release 改綁為「策略版本＋風控雜湊＋記憶快照」整體原子回滾**。
       * `campaign/rules.py`：借 `batch_from_one_release` 概念改為校驗 `strategy_version`＋`harness_hash`＋`memory_hash`。
       * `harness/diagnosis.py` ＋ `integrations/_shared/exp0/diagnose.py`：借嚴格 JSON Schema、失敗帶錯因重試 1 次再判 `invalid`、`forbidden_terms`、`prompt/schema/input` SHA-256、歸因映射（原版 `harness/weights/controller/uncertain` → 本專案 `harness/model/algorithm/uncertain`）與 `codex exec --json --output-schema --sandbox read-only` 用量解析（從 `turn.completed` 讀取；美元記 `"unrecorded"`）。
  3. **暫棄 `Human-Agent-Society/reef`（前期不架設伺服器）**：官方 2026-11 警告 `main` 分支正值 `control plane + workers` 大重構且強制要求 `git-lfs`，前期僅保留 **23 行** `rsi_core/reef_client.py` 空轉接口。

---

## 2. 核心演算法與業務邏輯細節

### 2.1 底層策略（V1 基準）、強平補強與人造結算

* **動態選幣（`universe_selector.py`）**：每日 `00:05 UTC` 篩選 24h 成交額 `$2,000萬–$3億 USDT`、7 日已實現波動率前 `30%`、精度 $\le 8$ 位（剔除 BTC/ETH/BNB/穩定幣）的 15 隻山寨幣；另監控 `BTCUSDT` 作為大盤熔斷風向標（不交易）。
* **進場與強平脈衝補強（`deep_bid_strategy.py`）**：
  * 監聽 `@depth20@100ms`、`@aggTrade`、`!forceOrder@arr`。
  * 因應 Binance `!forceOrder@arr` 每幣每 1000ms 只推最大一筆強平快照的限制，強平脈衝採 **雙訊號補強**：`!forceOrder@arr` 強平快照 ＋ `@aggTrade` 主動賣盤量能突增與 L2 買盤深度突降。
  * 觸發時於買一價下方動態深度（$k \times \text{ATR}$）掛 `Post-Only`（`GTX`）限價買單，吃連環強平造成的流動性錯殺。
* **出場（三重屏障法 Triple-Barrier）**：
  1. **上屏障（止盈）**：反彈觸及目標掛 Maker 止盈；
  2. **下屏障（硬止損）**：跌穿硬止損（預設 `-2.5%`）以 Market IOC 平倉（模擬盤加扣 `0.07%` 懲罰滑點）；
  3. **垂直屏障（時間結算鐘）**：到達最大持倉 TTL 強制市價平倉。
* **唯一保留 `[暫定]` 之參數**：V1 策略進出場確切閾值（掛單深度 $k \times \text{ATR}$、三重屏障 TP/SL/TTL 確切值）維持 `[暫定]`，須先以 Tardis 每月 1 號免費 L2 樣本＋`data.binance.vision` 插針統計（並結合實盤自錄 L2）完成分佈分析後，寫入第一份 `rsi_core/PLAN.md`（強制 **前 70% 探索 / 後 30% 盲測**）。

### 2.2 配對任務定義與統計判定（1:1 移植 `llm-honing` 數學核心）

* **雙層配對任務設計（解決獨立性與樣本量平衡）**：
  * **評分前鎖死**：使用錄下的真實主網 L2 數據，讓舊版（incumbent）與新版（candidate）各自離線重播，並於評分前將任務數量與順序寫入 `rsi_core/registry.json` 鎖死。
  * **主配對單位（進入 `PairedIntervalSelector` 判定）**：預設鎖定 **不重疊的 6 小時全組合時間桶**（`config/settings.yaml` 設 `bucket_hours: 6`，UTC `00/06/12/18`，每日 4 桶 `YYYY-MM-DD_B0..B3`，14 天即提供 56 個獨立樣本），將同一時間桶內所有標的之淨 PnL 加總為 **1 個獨立 task**，避免大盤暴跌日把多隻同步插針的山寨幣誤算為多個獨立樣本。
  * **輔助診斷維度**：保留 **`symbol × UTC day`** 拆解報表，排查利潤是否過度集中於單一幣種。
  * **金絲雀實盤階段**：以「新版實盤 Rollout」配對「同時段錄下 L2 跑舊版離線重播」做同時間桶檢驗，並同步監控「新版實盤 vs 新版離線重播」的滑點偏差。
* **雙尺度 PnL 映射（防時間桶截斷）**：
  $$u = \min\left(1.0,\ \max\left(0.0,\ 0.5 + \frac{\text{pnl}}{2 \times \text{scale}}\right)\right)$$
  * **單筆快圈復盤**：`loss_unit_r_usdt = 0.50`（`1R = $0.50 USDT`），單筆淨虧超 `-$0.50U` 進 Bad 桶；單筆診斷映射 `judge_single_scale_usdt = 1.00`（`2.0 × 1R`，刻意異於原版 demo 的 `4 × LOSS_UNIT`）。
  * **時間桶配對判定（進 `PairedIntervalSelector`）**：獨立採用 **`judge_bucket_scale_usdt = 3.00`**（對應 `max_concurrent_positions=3 × 2R`，避免全組合時間桶多筆加總後因超出 `±$1.00` 被截斷成 `0.0` / `1.0` 而對尾端大虧失明），並保留於 `rsi_core/PLAN.md` 評分前依樣本分佈鎖死調整之介面。
* **核心演算法（`statistics.py` + `selectors.py`）**：實作 **Waudby-Smith & Ramdas (2023) 投注信賴序列（Betting Confidence Sequence / Ville 不等式）**：
  * 分數差 $d_i = c_i - b_i \in [-1, 1]$，無常態分佈假設（抗金融肥尾偏態，將誤判率從普通常態區間的 `16%` 壓低至 `<= 2.0%`）。
  * 每筆注碼 $b_i = \min\left(\sqrt{\frac{2 \ln(2/(1-\text{confidence}))}{\text{planned} \cdot s_i^2}}, \frac{0.75}{1+m}\right)$（`MAX_BET = 0.75`，變異數 $s_i^2$ 嚴格只用第 $i$ 筆前歷史防未來函數），以 `math.log1p` 累計對數財富，並以 Illinois 割線法（`BOUND_TOLERANCE = 1e-6`）解上下界。
  * **三大特性**：(1) 支援中途偷睇（`looks > 1`）防 p-hacking；(2) **Crossed Ends（`low > high`）** 自動偵測體制漂移並強制拒絕；(3) `rounds_needed(paired_sd, effect, power=0.8)` 含 Siegmund 離散修正（`OVERSHOOT = 0.5826`）。
  * 輔助選擇器：`WinLossSelector`（bootstrap 固定 `seed=0, resamples=1000`）與 `NoRegressionSelector(max_regression=0.01)`。
* **統一 Gate（`rsi_core/judge.py`）**：
  * `kind="improve"` 需 `WinLossSelector` 或 `PairedIntervalSelector` 選中；`kind="cut_risk"` 需 `NoRegressionSelector(0.01)` 選中；
  * **強制內建四道加量門檻**：(1) 每筆均利不降、(2) 最差單筆不更差、(3) 最差單日不更差、(4) **前後兩半各自為正（Split-half positive）**，外加回放延遲 ≥ 真實延遲檢核。

### 2.3 證據門＋記憶演化迴路、每日排程與雙版日報（UTC+8，Locked Spec）

* **快圈復盤（`loss_unit = 1.0R = -$0.50U`）**：單筆淨虧超 `-$0.50U` 進 Bad 桶 → `diagnosis.py` 檢查 `storage/budget_summary.json`（`max_daily_tokens=300000` + `max_daily_calls=10`，美元記 `"unrecorded"`）→ `agent_bridge.py` 依 `config/settings.yaml` 可配置隔離策略呼叫 `codex exec --json --output-schema`（不無條件硬寫 `--ignore-user-config`/`--ignore-rules` 以免打斷本地 `~/.codex/config.toml` 中轉設定，且嚴禁掛載 MCP）→ 嚴格 JSON Schema 驗證（含 `uncertain` 棄權、`forbidden_terms` 掃描、SHA-256 留痕、失敗重試 1 次否則 `invalid`）→ 四類歸因分流：
  * `algorithm`：寫入 `rsi_core/registry.json` 走慢圈改進；
  * `model`：寫入 `rsi_core/memory/{name}.md` ＋ 更新 `INDEX.md`；
  * `harness`：開 Git 分支（`--sandbox workspace-write`）寫補丁與單元測試 → 發送 Discord `[批准合併並重啟]` 審批卡片；
  * `uncertain`：`postmortem.py` 標記 `[x] uncertain` 並自動列入 `07:53` Discord 一頁決策日報待人工檢視，**絕不自動改動策略、風控或記憶**。
* **每日排程（UTC+8，前期設計鎖定）**：
  * `00:05 UTC`：`universe_selector.py` 更新 15 隻目標幣；
  * `03:10 CST`：`job_0310_recalc_size.py` 結算昨日權益並更新 1/4 凱利上限（唯一允許升倉窗口 `03:00–03:59`）；
  * `07:40 CST`：`job_0740_nudge.py` 跑純規則 `whip.py`（5 項硬檢查：逾期、連 3 日無進展、超 1R 未復盤、Rollout 累計 PnL vs 帳戶權益反算誤差 `> $0.05U`、**改參數回放零差異異常**），寫入 `rsi_core/memos/YYYY-MM-DD.md`；
  * `07:53 CST`：`job_0753_daily_report.py` 喚醒 Codex 產出 **雙版日報**：
    1. **Discord 一頁決策版**（`#日報-daily-report`）：昨日盈虧、權益、Good/Bad 桶數、金絲雀進度（如 `18/40 筆，第 6/10 天`）、`[x] uncertain` 待人工檢視清單與 1–2 項需人工拍板事項；
    2. **本地／Git 逐行溯源審計版**（`rsi_core/memos/YYYY-MM-DD_audit.md`）：每筆訂單 ID、強平時間戳、掛單深度、滑價、動態 Funding 與公式拆解；
  * `08:05 CST`：`job_infra_watch.py` 抓取 Binance USDS-M Changelog 存 `rsi_core/infra_snap/` 做 `unified_diff` 並推播至 `#平台變更-infra-watch`。

### 2.4 三階段測試與上線路線（避免誤用 Testnet）

1. **Stage 1（頭 2–4 週，主網真實 L2 ＋ 刻薄版 Shadow Paper `$1,000U`）**：採做法 A 嚴格撮合，磨合整個證據門＋記憶演化迴路、23h 重連、動態 Funding 與 Discord 控制面。
2. **Stage 2（臨轉真錢前 1 天，Binance Testnet 驗收）**：僅跑 `trading/nodes/run_testnet_check.py` 驗證 1x 逐倉、GTX 拒單重試、撤單與 `/kill` API 流程（絕不把 Testnet 數據用於策略研究）。
3. **Stage 3（主網微額金絲雀實盤）**：維持鎖定原值硬上限——單筆金絲雀 **`$20U`**（跑滿 **40 筆真實 `live_canary` 成交且橫跨 ≥ 10 日**，並通過 4 道統計門檻方得解鎖 `1/4` 凱利單筆最高 **`$80U`／8% 權益**，同時最多 3 隻幣、總名義 `<= $250U`、單日虧損熔斷 `-$30U`、單筆 `1R = $0.50U`），實測對比「實盤 vs 同時段 L2 離線重播」的滑點偏差後，再依四道門檻放量。
   * **金額與門檻口徑拍板紀實（2026-12-27 Alex 明確裁決）**：
     * 上述風控硬上限（`$20U` 金絲雀 / `$80U` 封頂 / `0.25` 凱利 / `8%` / `40 筆` / `10 日` / `3 幣` / `$250U` 總曝險 / `-$30U` 日虧 / `1R = $0.50U`）由 Alex 於 2026-12-27 拍板（`2.原值`）確認沿用原值並硬編碼防弱化；
     * 兩個新收緊門檻（`min_liquidation_distance_pct = 25%`、`min_dsr = 0.95`）依 Alex 2026-12-27 三題拍板第 1 題：**維持現行原值且標記為 `[暫定，未經數據驗證，錄盤後重估]`，嚴禁弱化，亦絕不宣稱已獲數據驗證或核准定版**；
     * Funding 拆兩半（Alex 第 2 題）：預期 funding 成本計入估算已落地（Batch 1 消除 fallback `0.0`），高費率過濾列 `EXP-02` 待 14 日自錄主網 L2 後研究；
     * 零成交分模式（Alex 第 3 題）：`shadow`/`live_canary` 起步 `$20U`，`live_production` 一律 fail-closed `$0U`。

---

## 3. 每個 `.py` 檔案的完整職責清冊

### 3.1 `rsi_core/`（證據門＋記憶演化大腦與統計判定層）

* `registry.py`：管理 `rsi_core/registry.json`（10 欄位契約、`paired_tasks` 事前鎖定、`add()`、`overdue()`、`stale(days=3)`、永久保留失敗實驗）。
* `statistics.py`：1:1 移植 `llm-honing` 投注信賴序列、Illinois 割線法、`Crossed Ends` 與 `rounds_needed()`（`MAX_BET=0.75`, `BOUND_TOLERANCE=1e-6`, `OVERSHOOT=0.5826`）。
* `selectors.py`：1:1 移植 `WinLossSelector(seed=0, resamples=1000)`、`NoRegressionSelector(0.01)`、`PairedIntervalSelector`。
* `judge.py`：統一配對判定入口（時間桶配對採 `judge_bucket_scale_usdt = 3.00`、單筆診斷採 `judge_single_scale_usdt = 1.00`＋選擇器＋強制四道加量門檻＋前後兩半為正＋主 6h 時間桶與輔助 `symbol × UTC day` 拆解）。
* `chain.py`：借 `llm-honing` 概念實作 `rsi_core/commits.jsonl`（`flush()+os.fsync()`）、`parent_id` 校驗、**自寫啟動鏈條恢復** 與「策略＋風控＋記憶」整體原子回滾。
* `rules.py`：實作 `batch_from_one_release` 校驗器，嚴禁混合不同 `strategy_version` / `harness_hash` / `memory_hash` 的 Rollout。
* `whip.py`：07:40 純規則鞭策引擎（5 項硬檢查含 PnL 反算誤差 `> $0.05U` 與零差異異常），產出 `rsi_core/memos/YYYY-MM-DD.md`。
* `postmortem.py`：將結構化復盤結果寫入 `rsi_core/postmortems/YYYY-MM-DD_{task}.md`（單選 Checkbox＋SHA-256 證據；`uncertain` 標記 `[x] uncertain` 並轉列 `07:53` 日報待人工檢視，絕不自動改動策略/風控/記憶）。
* `memory.py`：管理 `rsi_core/memory/{name}.md`（YAML frontmatter、`Why`、`How to apply`）與 `rsi_core/memory/INDEX.md`。
* `distill.py`：掃描 `rsi_core/memory/*.md` 與 `rsi_core/postmortems/*.md` 導出 OpenAI chat 格式至 `storage/distill.jsonl`。
* `diagnosis.py`：嚴格 JSON Schema 驗證（含 `uncertain`、最多重試 1 次否則 `invalid`、`forbidden_terms`、`prompt/schema/input` SHA-256）＋讀寫 `storage/budget_summary.json`（`max_daily_tokens=300000`, `max_daily_calls=10`, `total_usd="unrecorded"`）。
* `agent_bridge.py`：參照 `exp0/diagnose.py` 呼叫 `codex exec --json --output-schema`，停用 MCP 與 config 隔離策略由 `config/settings.yaml` 控制（不無條件硬寫 `--ignore-user-config`/`--ignore-rules`，待本地實測 `codex exec --help` 鎖定），從 `turn.completed` 解析用量並記帳；Remote devbox 開發階段以 Mock 單元測試驗證。
* `infra_watch.py`：每日抓取 Binance USDS-M Changelog，去 HTML 存 `rsi_core/infra_snap/` 並產出 `unified_diff`。
* `reef_client.py`：保留原版 **23 行** 可選 HTTP 客戶端（無 `REEF_URL` 時 no-op）。

### 3.2 `trading/`（Nautilus Trader 1.231 核心交易、數據與硬風控層）

* `data/universe_selector.py`：掃描 Binance USDS-M 篩選 15 隻目標山寨幣（成交額、7 日波動率前 30%、精度 ≤ 8 位）。
* `data/funding_tracker.py`：拉取 `/fapi/v1/fundingInfo`（僅覆蓋異動幣種，其餘一律預設 `8h`）＋訂閱 `@markPrice` 更新 `nextFundingTime`，寫入 `storage/state.db`。
* `data/live_recorder.py`：主網 WS 24/7 錄製（`@depth20@100ms`、`@aggTrade`、`!forceOrder@arr`），23h 雙連線無縫重連、5 分鐘 Zstd 落盤 `storage/catalog/`、45 日自動清理。
* `data/hist_downloader.py`：下載 `Tardis.dev` 每月 1 號免費全量 L2（`book_snapshot_25`, `liquidations`）轉存 `ParquetDataCatalog`，以及 `data.binance.vision` `aggTrades` / `klines` 供宏觀插針統計（絕不把 `bookDepth` 當逐檔 L2）。
* `strategies/base_strategy.py`：繼承 Nautilus 1.231 `Strategy`，統一事件分發、強制調用 `harness/` 守衛、維護完整 FSM（`IDLE → PLACING → RESTING → CANCELING / ERROR_RETRY / IN_POSITION → CLOSING → CLOSED`）與 3 秒斷電恢復。
* `strategies/deep_bid_strategy.py`：V1 強平脈衝（`!forceOrder@arr` ＋ `@aggTrade`/L2 深度突降補強）＋動態 ATR 深掛 Post-Only 買單＋三重屏障出場。
* `strategies/strategy_config.py`：`pydantic` 策略可調參數定義（與硬風控物理隔離）。
* `harness/kelly_guard.py`：1/4 凱利公式（封頂 `$80U`、金絲雀 `$20U`、40 筆且跨 10 天解鎖）＋03:10 單向升倉棘輪。
* `harness/correlation_guard.py`：同時最多 3 隻幣、總曝險 `<= $250U`、日虧 `-$30U` 熔斷、BTC 5m/15m 急跌撤單冷卻 30m。
* `harness/order_guard.py`：強制 1x 逐倉、Post-Only 檢核、單筆封頂、不可取消 TTL 計時器。
* `harness/rollout_logger.py`：雙寫 SQLite（WAL）與 `storage/rollouts/` JSON、標記預設 6h `bucket_window_id`、若 Nautilus 1.231 無原生 `FundingSettlement` 則動態補扣 Funding、按 `net_pnl < -$0.50U` 分桶至 `good`/`bad`。
* `execution/mode_a_simulator.py`：做法 A 共享嚴格撮合模擬器（L2 排隊深度＋部分成交、入場／撤單／出場全鏈路 `250 ms` 延遲下限＋決策延遲揭露、單筆 aggTrade qty 跨單不重用、靜置過期與尾段 MTM 結算）。
* `nodes/run_sandbox.py`：主網真實 L2 ＋ `SandboxNautilusRuntime`／`StrictSandboxExecutionClient`（繼承 `SandboxExecutionClient` 綁定做法 A 規則，`$1,000U`、10 秒真實對帳與心跳）。
* `nodes/run_backtest.py`：經真實 Nautilus `BacktestEngine`＋`NautilusReplayBridgeStrategy` 驅動共享 `ModeAExecutionSimulator` 執行離線精準回放（S6-5 選項 (ii)）。
* `nodes/run_testnet_check.py`：Stage 2 臨轉真錢前 1 日驗收腳本（鎖定 `testnet.binancefuture.com`、驗證 1x 逐倉 / GTX 拒單 / 撤單 / `/kill`）。

### 3.3 `ops/`、`jobs/` 與 `scripts/`

* `scripts/probe_env.py`：五合一環境與 Nautilus 1.231 API 內省探測腳本（輸出 `storage/phase1_probe_report.json`）。
* `scripts/verify_plan_blind.py`：離線零連網重算 `rsi_core/evidence/exp_20261224_01_blind_klines_1m.csv.gz` SHA-256 與 `PLAN.md` 盲測全指標。
* `scripts/backup_state.py`：SQLite + Parquet + Git 一鍵熱備份與安全還原（強制 `--confirm-restore`、白名單、引擎鎖、HMAC/SHA-256 校驗與 stale lock 安全處理）。
* `ops/emergency.py`：統一緊急控制層（`/pause`、`/kill`、日虧與對帳異常觸發真撤單平倉，失敗回紅燈絕不假成功）。
* `ops/supervisor.py`：跨平台進程管家（Windows 本地＋Linux `systemd`），單一引擎鎖、commit-SHA 綁定、接收 Discord 批准訊號後於合併後樹跑 `pytest` 才提交並優雅重啟引擎。
* `ops/watchdog.py`：獨立心跳監控（30s 超時 / WS 斷線 / 日虧熔斷 → 緊急撤單平倉＋Webhook 警報）。
* `ops/notifier_discord.py`：4 頻道 Webhook 推送＋`discord.py` Bot（`/status`、`/pause`、`/kill`、`/registry`＋一次性過期 nonce 審批按鈕，保護 `main`/`master`/`HEAD` 禁批）。
* `ops/scheduler.py`：跨平台純 Python 排程守護（統一管 00:05 UTC / 03:10 / 07:40 / 07:53 / 08:05 CST 及每 5 分鐘掃 Bad 桶，含例外隔離、持久去重、補跑與並發鎖）。
* `jobs/job_0310_recalc_size.py` / `job_0740_nudge.py` / `job_0753_daily_report.py` / `job_bad_rollout_review.py` / `job_infra_watch.py`：五項定時任務腳本。

### 3.4 `docs/` 與 `tests/`（前置安全清單與防回歸對抗測試樹）

* `docs/PRE_LIVE_SECURITY_PREREQUISITES.md`：Class B（同 UID／同檔案系統權限邊界）5 項真錢部署安全前置清單（`B-1 #38`、`B-2 #13`、`B-3 #12`、`B-4 #28`、`B-5 #29`），全數維持 **OPEN（未關閉）**。
* `tests/` 完整測試檔清冊（區分基礎模組測試、R1–R10 初審修復、S1–S8 二次修復、Post-S8/Post-S8b 探針，以及 Batch 1–Batch 3 端到端對抗測試）：
  * **基礎模組測試（17 檔）**：`test_agent_bridge_mock.py`、`test_chain_recovery.py`、`test_correlation_guard.py`、`test_deep_bid_and_backtest.py`、`test_diagnosis_budget.py`、`test_funding_settlement.py`、`test_hist_downloader.py`、`test_kelly_ratchet.py`、`test_live_recorder.py`、`test_notifier_discord.py`、`test_ops_control.py`、`test_paired_gate.py`、`test_phase5_ops_and_backup.py`、`test_rollout_bucketing.py`、`test_sandbox_mode_a.py`、`test_universe_selector.py`、`test_whip_and_rsi_loop.py`。
  * **R1–R10 審計修復測試（10 檔）**：`test_r1_emergency_paths.py` ～ `test_r10_ops_hardening.py`。
  * **S1–S8 與 Post-S8 測試（10 檔）**：`test_s1_live_lock_canary_and_verifier.py` ～ `test_s8_honesty_and_anchors.py`、`test_post_s8_residuals_and_perp_risk.py`、`test_post_s8b_delta_probes.py`。
  * **Batch 1–Batch 3 接線、防偽封版與文件誠實化測試（10 檔）**：`test_batch1_production_wiring_e2e.py`、`test_batch1b_residuals_e2e.py`、`test_batch1c_residuals_e2e.py`、`test_batch1d_residuals_e2e.py`、`test_batch2_agent_security_e2e.py`、`test_batch2b_residuals_e2e.py`、`test_batch2c_residuals_e2e.py`、`test_batch1e_2d_class_a_e2e.py`、`test_batch1f_2e_final_class_a_e2e.py`、`test_batch3_docs_honesty_and_relative_clocks.py`。
  * *誠實口徑註記*：AST `def test_*` 函數數與 `pytest` collected 測試數因 `@pytest.mark.parametrize` 展開而不同，每次驗收報告須分別明確列出兩者；且在 Alex 於本機 Windows 獨立執行 `uv run pytest -v` 留存完整 log 前，Devbox 測試通過數一律視為待本機覆核。

---

## 4. 完整工程開發順序（預估 15–18 個開發日）與目前進度

> **雙軌分計鐵律**：工程／防偽線進度與策略邊際進度**嚴格分開計算**——工程防偽線已於 `ab56094` 封版，但**策略邊際線（`#1–#5` / `EXP-02`）目前仍為 0 進展**（`EXP-20261224-01` 於 1m K 線盲測已誠實淘汰），絕不用工程進度掩蓋策略邊際未驗證的事實。

| 階段 | 核心交付內容 | 預估工期 | 目前狀態 |
| :--- | :--- | :--- | :--- |
| **Phase 0（規格對齊）** | 閱讀全部參考倉與檔案、線上查證、10 題拍板＋6 點精修、鎖定 `GEMINI.md` 與 `PROGRESS.md` | 0.5 天 | **已完成並獲核准** |
| **Phase 1 Step 1** | Phase 1 基建落地倉庫根目錄，於 Linux remote devbox 跑完 `init_project.sh`＋`probe_env.py`（實測確認：`SimulatedExchange`/`OrderMatchingEngine` 位於 `nautilus_trader.backtest.engine`、`native_funding_settlement_supported=false`、原生 `SandboxExecutionClient` 預設 `prob_fill_on_limit=1.0`/`LatencyModel(0)`/`queue_position=False`/`use_message_queue=False`、無原生 Liquidation 符號、devbox 連 Binance REST HTTP 451） | 0.5 天 | **已完成並已提交** |
| **Phase 1 Step 2** | `universe_selector.py`、`funding_tracker.py`、`live_recorder.py`（落地 2026 Binance `/public/stream` + `/market/stream` 分流、JSON `SUBSCRIBE`、23h 雙連線無縫重連與 3m ping/pong）、`hist_downloader.py`（已實測 Tardis `WIFUSDT` 免費 L2 轉 `ParquetDataCatalog`＋DuckDB 驗證 10,200 deltas）、基礎 Discord 4 頻道 Webhook | 2.5 天 | **已完成並已提交** |
| **Phase 2** | `trading/harness/` 全套守衛＋單元測試、`base_strategy.py`（完整 FSM 與 3 秒恢復）、`run_sandbox.py`、`supervisor.py`、`watchdog.py`、完整 `notifier_discord.py` | 4–5 天 | **已完成並已提交** |
| **Phase 3** | `rsi_core/` 統計與版本鏈（1:1 移植 `statistics`/`selectors`、四道門檻＋6h 雙尺度 `judge`、自寫恢復與原子回滾 `chain`、`rules`）、`run_backtest.py`、`deep_bid_strategy.py`、第一份 `rsi_core/PLAN.md`（`EXP-20261224-01`）與 `rsi_core/templates/PLAN.md` | 3–4 天 | **已完成並已提交** |
| **Phase 4** | `rsi_core/` 雙迴圈（`registry`/`whip`/`postmortem`/`memory`/`distill`/`diagnosis`/`agent_bridge` 含 Mock 測試/`infra_watch`/`reef_client` 23 行）、`AGENTS.md`、5 個 `jobs/job_*.py`、`ops/scheduler.py` | 3–4 天 | **已完成並已提交** |
| **Phase 5** | `run_testnet_check.py`、`backup_state.py`、`ops/systemd/*.service`、`README.md` 基礎落地 | 2 天 | **程式碼交付完成** |
| **審計修復 R0–R10（`138e9d1`）** | 針對第三方初審（`AUDIT_b571d3d_2026-12-25`）分階段修復，後經複審（`REPAIR_SPEC_138e9d1_2026-12-26`）發現 27 項 PARTIAL 與 10 項新增缺口，轉入 S1–S8 二次修復 | — | **已推送（`138e9d1`），缺口由後續批次收斂** |
| **二次修復 S1–S8（`bdfcffd`）** | S1 真錢硬鎖＋階段解鎖＋實盤模式驗證器；S2 Agent 沙盒/分支/env/並發預留原子鎖/診斷；S3 Judge/Chain/Registry/盲測證據鏈；S4 緊急控制/Supervisor/Discord/Scheduler；S5 Harness 曝險與日虧帳本；S6 Mode A＋Nautilus 選項 (ii)；S7 數據完整性與備份還原；S8 文件誠實化 | — | **已推送（`bdfcffd`）；S3–S8 獨立補驗債（`#34`）與實機項目仍 OPEN** |
| **Post-S8（`a9ee3a9`）與 Post-S8b（`a185a29`）** | 依 Alex 2026-12-27 拍板修補 S1/S2 殘餘、新增 UM `st==1`/ADL/DSR/trials 與硬編碼上限；第三方複驗 `VERIFICATION_a185a29` 核定 `1 FIXED (#30) / 16 PARTIAL / 1 NOT FIXED (#16)`（指出 production caller 斷線、防偽殘口與文件口徑問題），遂分批進入 Batch 1–Batch 3 逐批推進 | — | **均已推送至 `origin/main`（`a9ee3a9`、`a185a29`）；缺口移交 Batch 1–3 收斂** |
| **Batch 1–1d 與 Batch 2–2c（`83a3f79`..`3a5622e`）** | 逐批推送、逐批經第三方覆驗：完成 production caller 真實接線（DSR / ADL / Funding 預期成本與消除 fallback 0.0 / UM `st=1` / Kelly 零成交分模式 / OrderGuard 驗證器白名單）及 `#11/#12/#13/#14/#16a/#17/#18/#21/#28/#29/#31/#38` 應用層反篡改加固 | — | **均已推送並逐批有條件通過覆驗** |
| **Batch 1e+2d（`6bfb42e`）與 Batch 1f+2e（`ab56094`）** | 依威脅模型拍板：清完 8+4 項 Class A 應用層邏輯缺陷（`#38/#13/#12/#16a/#17/#28/#29/#31`），並獨立建立 [`docs/PRE_LIVE_SECURITY_PREREQUISITES.md`](./docs/PRE_LIVE_SECURITY_PREREQUISITES.md) 記錄 Class B 五項真錢部署前置（未關閉） | — | **已推送至 `origin/main`（`ab56094`）並通過覆驗；防偽線正式封版，不再開新防偽批次** |
| **Batch 3（文件誠實化＋相對日期 Fixture）** | 修正 `#15`（金額口徑一致與拍板紀實）、`#32`（真實推送與階段門紀錄）、`#33`（移除 `pyproject.toml` OPD 過大宣稱、補齊測試樹、修補 Probe 6 DB clamp 真實斷言、建立第 7 節未關閉總帳），並將 `tests/` 內全部 50+ 處 `BudgetLedger` 固定日期 fixture 改為 CST 相對日期（解除 `#29` 7 天時鐘下限時間炸彈）；`#29/#31` 殘口與 Class B 五項維持 **OPEN** 不寫關閉 | — | **已推送至 `origin/main` 等覆驗；隨後進入本地 Windows 獨立 pytest 與影子實機錄盤** |

---

## 5. 分類全部驗收標準（A – F 類：嚴格區分「Devbox 單元／離線測試（待本機獨立覆核）」vs「待實機驗證」）

> **誠實分層原則**：以下 `[x]` 僅代表**在 Antigravity Linux Remote Devbox 內的自動化單元／離線整合測試通過**（舊版報告宣稱之「106 項全綠」及 S1–S8 / Post-S8 devbox 測試數在 **Alex 於 Windows 本機親自執行 `uv run pytest -v` 並留存完整 log 之前，一律視為尚未獨立驗證**）；凡涉及主網長時錄盤、真實 Codex/Discord/Binance API、Windows/GCP 上雲或 7 日全自動運行者，一律維持 **`[ ]`（待實機驗證）**，絕不把單元測試等同實機驗收。

### A. 環境與數據類

* \[x\] **A1（Devbox 離線已測，待本機覆核）**：`probe_env.py` 在 Linux remote devbox 回報 `nautilus_trader==1.231.0` 精確 API 簽名，並輸出 `storage/phase1_probe_report.json`。
* \[ \] **A2（待實機驗證）**：`live_recorder.py` 在非受限環境連續運行 48 小時零崩潰、滿 23 小時完成雙連線排空交接無漏包，產出的 Parquet 可被 DuckDB 與 `BacktestEngine` 正常讀取。（缺欄位不偽造 `0.0`、失敗保留 buffer、SUBSCRIBE 錯誤、排空交接、gap 記錄與 `!forceOrder@arr` UM `st==1` 過濾已於 R7/S7/S8/Post-S8 單元驗證；48h 主網實盤錄製尚未於實機執行）
* \[x\] **A3（Devbox 離線已測，待本機覆核）**：`funding_tracker.py` 正確套用「`/fapi/v1/fundingInfo` 異動覆蓋＋全量清除舊覆寫＋預設 8h」、缺費率 fail-closed、拒絕未來費率回填、按結算標記價計息並校驗時間戳新鮮度，並提供官方 `GET /fapi/v1/symbolAdlRisk` 與 Mark/Last 價差尾險檢核（R7/S7/Post-S8 單元驗證通過）。

### B. 硬風控與安全類（Harness）

* \[x\] **B1（盤中棘輪＋無量綱凱利，Devbox 離線已測，待本機覆核）**：`test_kelly_ratchet.py`、`test_r8_kelly_and_plan.py`、`test_s1_live_lock_canary_and_verifier.py`、`test_s5_hard_risk_residuals.py` 與 `test_post_s8_residuals_and_perp_risk.py` 驗證非 `03:00–03:59` 升倉 100% 攔截、無量綱 $f_{\text{notional}}^* = p/L - q/W$、Alex 拍板硬編碼上限（`$20U`/`$80U`/`0.25`）、階段解鎖（`SHADOW_PAPER → LIVE_CANARY → LIVE_KELLY`）、實盤 `execution_mode` 過濾與重啟無條件防 DB 篡改撤銷。
* \[x\] **B2（防共振鎖，Devbox 離線已測，待本機覆核）**：`test_correlation_guard.py`、`test_r3_fail_closed_guards.py`、`test_s5_hard_risk_residuals.py` 與 `test_post_s8_residuals_and_perp_risk.py` 驗證 Alex 拍板硬編碼上限（`3` 幣/`$250U`/`-$30U`）、並發／resting 曝險預留事件帳本、BTC 斷線阻擋、BTC 急跌持久化冷卻與真撤單重試。
* \[x\] **B3（單日熔斷，Devbox 離線已測，待本機覆核）**：`test_r1_emergency_paths.py`、`test_r3_fail_closed_guards.py`、`test_s4_control_plane.py` 與 `test_s5_hard_risk_residuals.py` 驗證日虧達 `-$30U` 及重啟後鎖定狀態均觸發真撤單＋平倉＋失敗紅燈，不假成功。
* \[x\] **B4（權限隔離，Devbox 離線已測，待本機覆核）**：`test_r5_agent_permissions_and_budget.py`、`test_s2_agent_backdoor_and_budget.py` 與 `test_post_s8_residuals_and_perp_risk.py` 透過真實 Git 倉庫驗證 Codex 無法直改 `main`、rename 繞過、篡改 `.git/hooks` 或唯讀 `harness/`，遞歸＋專案 `.codex/config.toml` MCP 禁令、缺 `HOME`/`CODEX_HOME` fail-closed，子進程 env 白名單與 reply 密鑰掃描（含 JWT 與 64-char Binance 憑證）屏蔽所有密鑰。

### C. 撮合與回放一致性類

* \[x\] **C1（做法 A 嚴格撮合，Devbox 離線已測，待本機覆核）**：`trading/execution/mode_a_simulator.py` 落地排隊深度＋部分成交、入場／撤單／出場全鏈路 `250 ms` 延遲下限（含決策延遲揭露）、單筆 aggTrade qty 跨單不重用、靜置過期與尾段 MTM 結算（R4/S6 單元驗證通過）。
* \[ \] **C2（實盤 24h 回放對拍 — 待實機驗證）**：`run_backtest.py`（經 Nautilus `BacktestEngine`）與 `run_sandbox.py`（經 `SandboxNautilusRuntime`／`StrictSandboxExecutionClient`）共用 `ModeAExecutionSimulator` 並通過**離線同模擬器確定性回歸測試**（`test_r4_honest_matching_and_fsm.py`、`test_s6_matching_fsm_nautilus.py`）；該測試僅防離線接線漂移，**絕不等於** 24h 主網實盤錄製 vs 離線重播之真實 C2 對拍（尚未於實機執行）。
* \[x\] **C3（斷網自癒與完整 FSM，Devbox 離線已測，待本機覆核）**：`test_r4_honest_matching_and_fsm.py` 與 `test_s6_matching_fsm_nautilus.py` 驗證 `synchronous=FULL` DB 先寫、單調 `rollout_id_seq`、原子冪等 `finalize_exit`、卡死狀態恢復、標記價止損與對帳異常真停機。

### D. 證據門＋記憶演化迴路與統計判定類

* \[x\] **D1（6h 時間桶配對、四道門檻與 DSR 多重檢定，Devbox 離線已測，待本機覆核）**：`test_paired_gate.py`、`test_r6_gate_chain_registry_immutability.py`、`test_s3_judge_chain_registry_and_plan.py`、`test_s8_honesty_and_anchors.py` 與 `test_post_s8_residuals_and_perp_risk.py` 隔離驗證全部四道加量門檻（含 `worst_day_not_worse` 完整獨立隔離）、`PairedInterval` 必過、50% 桶覆蓋下限、防空候選、HMAC/digest 封簽，以及 Bailey & López de Prado (2014) 純 stdlib `compute_deflated_sharpe_ratio` 與 append-only `trials_count`。
* \[x\] **D2（1.0R 精準分桶與防跨版污染，Devbox 離線已測，待本機覆核）**：`rollout_logger.py` Append-Only＋保留 Maker 返佣＋記錄 `execution_mode`＋統一 `exit_ts_utc` 歸桶、`rules.py` 納入 `risk_limits_hash` 與有限延遲校驗、`job_bad_rollout_review.py` 對反覆 `invalid` 進行冷卻與隔離。
* \[x\] **D3（反算與零差異自查，Devbox 離線已測，待本機覆核）**：`07:40` `whip.py` 檢出 5 項硬異常（缺 PnL/equity 警報不 fallback 0）並產出每日備忘錄。
* \[x\] **D4（自寫鏈條恢復與原子回滾，Devbox 離線已測，待本機覆核）**：`test_r6_gate_chain_registry_immutability.py`、`test_s3_judge_chain_registry_and_plan.py` 與 `test_s8_honesty_and_anchors.py` 驗證 `publish` 強制真實封簽四道門＋磁碟重算 pinned hash、`rollback` 兩階段 intent＋`restore_hook` 與反向分叉偵測、WAL 斷鏈與重複 ID 偵測。

### E. 運維、Discord 控制台與 Codex 預算熔斷類

* \[x\] **E1（4 頻道與指令，Devbox Mock 已測，待本機覆核）**：`test_r1_emergency_paths.py`、`test_r2_single_engine_and_gate.py`、`test_s4_control_plane.py` 與 `test_s8_honesty_and_anchors.py` 驗證 `/status`、`/kill` 與 `/pause` 真撤單平倉、未綁定 callback fail-closed、未授權攔截、一次性過期 nonce＋commit-SHA 綁定＋拒絕審批 `main`/`master`/`HEAD`。
* \[x\] **E2（一鍵批准自動重啟閉環，Devbox 真 Git 已測，待本機覆核）**：`test_r2_single_engine_and_gate.py` 與 `test_s4_control_plane.py` 驗證單一引擎鎖、合併後樹跑 `pytest` 才准提交、`dirty tree`／分岔檢查與分支白名單；GCP `systemd`＋`polkit` 非互動重啟仍待實機驗證。
* \[x\] **E3（Codex 預算與契約，Devbox Mock 已測，待本機覆核）**：`test_r5_agent_permissions_and_budget.py`、`test_diagnosis_budget.py`、`test_s2_agent_backdoor_and_budget.py` 與 `test_post_s8_residuals_and_perp_risk.py` 驗證並發前原子預留、超額單次拒呼、結算超額強制入帳並熔斷、損壞帳本 fail-closed、失敗記帳、系統時鐘防偽、跨進程檔案鎖、零用量 fail-closed、`uncertain` 禁帶記憶規則（美元固定 `"unrecorded"` 且不計入交易 PnL/reward，以每日 token/calls 硬上限控管）。

### F. 上雲遷移與 24/7 穩定度類（全屬待實機驗證）

* \[ \] **F1（Windows 先行驗證 → 無縫上雲與 90 天遷移，待實機驗證）**：`backup_state.py` 已通過白名單、symlink 拒收、引擎鎖、stale lock 安全報錯、覆寫確認、HMAC 與 SHA-256 測試。**`ops/systemd/*.service` 最小權限落差誠實揭露（新增-10）**：5 份 unit 皆具備 `NoNewPrivileges`/`PrivateTmp`/`ProtectSystem=strict`/`UMask=0077`，其中**僅 `nautilus-rsi-recorder.service` 完全無 `EnvironmentFile=`（真正零密鑰）**；其餘 4 份（`engine`/`discord`/`watchdog`/`scheduler`）皆同時列出 `EnvironmentFile=-/.../.env.<service>` 與回退 `EnvironmentFile=-/.../.env`，若部署時直接保留單一總 `.env`，該 4 個服務將同時載入全部密鑰——**運維人員上雲時必須依服務拆分為 `.env.<service>`（`chmod 600`）並移除總 `.env`** 才能達成真正的每服務最小密鑰隔離。此外，Windows 本地 `probe_env.py --test-codex-exec`、`supervisor.py` 與 GCP 東京 Ubuntu `systemd`＋`polkit` 非互動重啟均**尚未於實機驗證**。
* \[ \] **F2（連續 7 日全自動，待實機驗證）**：`ops/scheduler.py` 已完成例外隔離、持久去重、補跑與並發鎖，且 `job_0310_recalc_size.py` 已改為驗證 `registry.json` 中具真實 `decision_digest` 之 `gate_summary`（拒絕手造 dict）；尚未於實機完成連續 7 日全自動觀察。

---

## 6. 非核心模組凍結清單與下一步操作（真錢放行前硬閘門）

### 6.1 非核心模組凍結清單（2026-12-27 經 Alex 拍板同意，待 `EXP-02` 驗證正邊際前停加新功能）

在 `EXP-02`（或後續候選策略）於自錄真實主網 L2 證明正邊際之前，**停止對以下非核心周邊模組開發新功能**（僅允許修復已驗證之安全／崩潰 bug）：

* **Discord 控制面**（`ops/notifier_discord.py`）：維持既有指令與審批機制，不新增互動面板或花俏指令。
* **備份／遷移工具**（`scripts/backup_state.py`）：已具 HMAC/SHA-256/鎖檢核，不追加額外備份策略。
* **Systemd / Polkit 拋光**（`ops/systemd/`）：待實機上雲驗證，不再紙面堆疊新設定。

### 6.2 下一步操作（嚴格順序）

截至 2026-12-29，**S1–S8（`bdfcffd`）、Post-S8（`a9ee3a9`）、Post-S8b（`a185a29`）、Batch 1–1d、Batch 2–2c、Batch 1e+2d（`6bfb42e`）與 Batch 1f+2e（`ab56094`）均已經 Alex 核准推送至 GitHub `origin/main`**；其中 **Batch 1f+2e（`ab56094`）已通過第三方覆驗，防偽安全線正式封版（不再開新防偽批次）**。本次 **Batch 3（`#15/#32/#33` 文件誠實化＋全部 `BudgetLedger` 相對日期 Fixture 轉換）** 依核准推送至 `origin/main` 後停下等待覆驗。R9 產品決策維持選項 A（`1x` 逐倉 USDS-M 永續），**真錢仍維持硬鎖（`live_capital_unlocked: false`）**；後續順序嚴格為：

1. **Batch 3 覆驗通過（文件誠實化＋相對日期 Fixture 結案）**：確認 `#15/#32/#33`、Probe 6 實測與全部相對日期 Fixture 覆驗過關，不再回頭開新防偽批次。
2. **Alex 於本地 Windows 10/11 獨立執行全套測試（清償本機獨立 `pytest` 驗證債）並啟動影子實機與主網 L2 錄製（A2）**：拉取最新 `origin/main`、執行 `uv sync` 後跑 `uv run pytest -v` 留存完整 log，確認 `config/risk_limits.yaml` 中 `live_capital_unlocked: false`；同時實測 `.\init_project.ps1`、`codex exec --help`、`probe_env.py --test-codex-exec` 並於非受限環境啟動 `live_recorder.py` 與 `run_sandbox.py` 開始自錄 14 日主網真實 L2＋UM 強平流（`st==1`）。
3. **遷移至 GCP 東京（`asia-northeast1`）完成實機前置（A2 / C2 / F1 / F2）與 Class B 五項前置驗收**：依服務拆分 `.env.engine`/`.env.discord`/`.env.watchdog`/`.env.scheduler`（移除總 `.env`），安裝 5 份 `ops/systemd/nautilus-rsi-*.service` 與 `50-nautilus-rsi-discord.rules.example` 並實測 Discord 非互動 `systemctl restart`、完成 A2 48h/14d 主網真實 L2 錄盤、C2 實盤 vs 離線回放對拍與 F2 連續 7 日全自動；**任何真錢放行前必須逐項完成 [`docs/PRE_LIVE_SECURITY_PREREQUISITES.md`](./docs/PRE_LIVE_SECURITY_PREREQUISITES.md) 之 B-1 至 B-5 全部基礎設施隔離**。
4. **策略邊際驗證（`EXP-02`：先研究後實盤）**：
   * 基於自錄 14 日主網真實 L2，先進行 **BTC/ETH vs 山寨幣 Markout（微觀逆向選擇）分析**，再評估候選分支（如 2A ATR 自適應深度／2B Funding Carry 高費率過濾）；
   * 同步以真實錄盤數據重估兩項 `[暫定，未經數據驗證，錄盤後重估]` 門檻（`min_liquidation_distance_pct = 25%`、`min_dsr = 0.95`）；
   * 每次嘗試必須呼叫 `Registry.record_trial()` 累計全域 `trials_count`，並以 `compute_deflated_sharpe_ratio()` 檢核多重檢定膨脹；
   * **統計檢定力誠實揭露（由 `PairedIntervalSelector.rounds_needed()` 確定性算出）**：在 `judge_bucket_scale_usdt = 3.00` 下，14 日（56 個 6h 桶）僅對 `+$1.00/6h` 等級之大效應具 80% 檢定力；若真實效應為較務實的 `+$0.25/6h`（配對標準差 `$0.50–$1.00`），需累計約 **150–214 個 6h 桶（37.5–53.5 天）** 才具足夠檢定力，切勿在樣本不足時強行放量。
5. **微額金絲雀驗證（Stage 2 → Stage 3）**：通過 `run_testnet_check.py` 且完成 B-1 至 B-5 真錢安全前置後，方可以 `$20U` 單筆跑滿 40 筆真實 `live_canary` 成交／橫跨 ≥ 10 日驗證，絕不跳步。

---

## 7. 未關閉項目總帳（Open Master Ledger — 嚴禁標記關閉）

> **誠實總帳鐵律**：防偽線已於 `ab56094`（Batch 1f+2e）封版，不再開新防偽批次；以下項目皆為**明確未關閉（OPEN）項目**，保留於總帳持續追蹤，嚴禁於任何文件或 commit 訊息宣稱已關閉。

| 編號 / 類別 | 項目說明 | 目前狀態 | 後續關閉條件 / 承接路徑 |
| :--- | :--- | :--- | :--- |
| **`#29` 殘口（預算帳本）** | 除 Class B `B-5` 同 UID 跨重啟三檔全刪外，本機檔案帳本於中轉 API 伺服器端未設硬配額前仍受單機時間邊界（±7 天窗）與進程內邊界約束；防偽線已封版，不再追加純 Python 補丁 | **OPEN（未關閉）** | 於中轉 API 供應商後台設定獨立硬配額（`<= 300,000 tokens/day`、`<= 10 calls/day`）＋ OS 隔離外部錨點 |
| **`#31` 殘口（密鑰掃描）** | 多編碼／前綴／RHS 掃描屬防禦縱深（defense-in-depth），無法窮盡任意客製混淆、非賦值高熵隨機字串或超長結構化變體；防偽線已封版，不再追加正則軍備競賽 | **OPEN（未關閉）** | 以最小權限隔離環境（不將真錢 API Secret 掛載至 Agent 沙盒與讀模式服務）作為根本邊界 |
| **Class B — `B-1 (#38)`** | Rollout SQLite 與外部單調錨點跨重啟同 UID 全清／快照回滾 | **OPEN（未關閉 / 真錢前置）** | 詳見 [`docs/PRE_LIVE_SECURITY_PREREQUISITES.md`](./docs/PRE_LIVE_SECURITY_PREREQUISITES.md) `B-1`（獨立權限錨點＋WORM 遠端備份） |
| **Class B — `B-2 (#13)`** | 外部 HMAC 密鑰檔與 ReleaseChain WAL 外部頭錨點跨重啟雙刪 | **OPEN（未關閉 / 真錢前置）** | 詳見 [`docs/PRE_LIVE_SECURITY_PREREQUISITES.md`](./docs/PRE_LIVE_SECURITY_PREREQUISITES.md) `B-2`（`systemd LoadCredential=` / Secret Manager ＋ 遠端 WORM 摘要對帳） |
| **Class B — `B-3 (#12)`** | `registry.json` 與路徑／譜系雙外部錨點跨重啟全清 | **OPEN（未關閉 / 真錢前置）** | 詳見 [`docs/PRE_LIVE_SECURITY_PREREQUISITES.md`](./docs/PRE_LIVE_SECURITY_PREREQUISITES.md) `B-3`（GitHub Branch Protection ＋ CI 驗證 `total_trials` 單調不減） |
| **Class B — `B-4 (#28)`** | Codex 寫模式沙盒對 `.git` 外移至 sibling 與 `.git/objects` 不可逆刪除 | **OPEN（未關閉 / 真錢前置）** | 詳見 [`docs/PRE_LIVE_SECURITY_PREREQUISITES.md`](./docs/PRE_LIVE_SECURITY_PREREQUISITES.md) `B-4`（寫模式僅限一次性隔離 clone／容器／低權限帳號，生產目錄唯讀掛載） |
| **Class B — `B-5 (#29)`** | Codex 每日預算帳本＋雙錨點跨重啟三檔全刪 | **OPEN（未關閉 / 真錢前置）** | 詳見 [`docs/PRE_LIVE_SECURITY_PREREQUISITES.md`](./docs/PRE_LIVE_SECURITY_PREREQUISITES.md) `B-5`（伺服器端 API 硬上限＋獨立 OS 權限錨點） |
| **`#34`（S3–S8 與本機驗證債）** | S3–S8 尚未於獨立覆核清償；Alex 本機 Windows `uv run pytest -v` 完整 log 尚未產出 | **OPEN（未關閉）** | Alex 於本地 Windows 執行 `uv run pytest -v` 留存完整 log，並按需分批覆核 S3–S8 |
| **策略邊際（`#1–#5` / `EXP-02`）** | `EXP-20261224-01` 於 1m K 線盲測已淘汰；目前策略邊際仍為 **0 進展**；高費率過濾（Funding Carry）與兩項 `[暫定]` 門檻待實盤數據重估 | **OPEN（未關閉 — 0 進展）** | 完成 14 日自錄主網真實 L2 錄盤 → 事前登記 `EXP-02` → 通過 70/30 盲測、DSR 與四道加量門檻 |
| **實機驗收（`A2`/`C2`/`F1`/`F2` / Stage 2 / Stage 3）** | 48h/14d 主網 L2 錄盤、24h 實盤 vs 回放對拍、Windows `codex exec` 實測、GCP `systemd`＋`polkit`、7 日全自動、Testnet API 驗收與 `$20U` 40 筆/10 日金絲雀均未於實機執行 | **OPEN（未關閉）** | Batch 3 過關後即切入本地 Windows 影子實機與主網 L2 錄盤 |




