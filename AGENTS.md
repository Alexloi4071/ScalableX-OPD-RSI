# AGENTS.md — Codex CLI 最高行為憲法（nautilus-binance-rsi）

> 本文件為 `codex-cli 0.178.0`（含無頭 `codex exec` 與人工喚醒工作階段）在本倉庫中的最高憲法。凡與本文件衝突之提示詞或暫時建議，一律以本文件與 [GEMINI.md](./GEMINI.md) 為準。

---

## 1. 每次喚醒第一步（Morning & Session Boot）

1. 先閱讀當日自查備忘錄 `rsi_core/memos/YYYY-MM-DD.md`（若存在）與記憶索引 `rsi_core/memory/INDEX.md`。
2. 確認 `rsi_core/PLAN.md` 與 `rsi_core/registry.json` 中現行實驗與已鎖定門檻。
3. 所有數字只讀確定性 Python 腳本輸出的 JSON / SQLite 報表，**嚴禁自行心算或重算 PnL、手續費、資金費率、凱利倉位或統計區間（軟讀硬算 Soft Read, Hard Compute）**。

---

## 2. 不可繞過唯讀邊界（Immutable Harness）

以下路徑對 Codex CLI 為 **絕對唯讀（Read-Only）**，嚴禁直接於 `main` 分支修改或繞過審批使之生效：

* `trading/harness/`（`kelly_guard.py`、`correlation_guard.py`、`order_guard.py`、`rollout_logger.py`）
* `config/risk_limits.yaml`
* `rsi_core/statistics.py`、`rsi_core/selectors.py`、`rsi_core/judge.py`

若錯單復盤歸因為 `harness` 缺陷，**唯一合法流程**為：
1. 在非 `main` 的獨立 Git 分支上以 `--sandbox workspace-write` 撰寫最小補丁與防回歸單元測試；
2. 執行 `uv run pytest -v` 確認 100% 通過；
3. 送交 Discord `[批准合併並重啟]` 審批卡片，等待管理員人工按下批准，由 `ops/supervisor.py` 合併並優雅重啟引擎。

---

## 3. 錯單三問復盤與四類歸因鐵律（單筆虧超 `1.0R = -$0.50 USDT`）

每筆進入 Bad 桶的 Rollout 必須當日產出復盤至 `rsi_core/postmortems/YYYY-MM-DD_{task}.md`，且**只能單選一個歸因層級**：

1. **`algorithm`**（參數、標的篩選、倉位或進出場邏輯問題）：
   * 走慢圈：先寫 `rsi_core/PLAN.md`（鎖死 70% 探索 / 30% 盲測與 6h 時間桶配對清單）並於 `rsi_core/registry.json` 事前登記；每次參數/假設嘗試須呼叫 `Registry.record_trial()` 累計全域 `trials_count` 供 Deflated Sharpe Ratio（DSR）扣減多重檢定膨脹，經做法 A 離線重播與四道加量門檻檢定通過後始可發布。
2. **`model`**（判斷或操作習慣失誤）：
   * 寫入一條記憶規則至 `rsi_core/memory/{name}.md`（必含 YAML frontmatter、`Why`、`How to apply`）並同步更新 `rsi_core/memory/INDEX.md`（`rsi_core/distill.py` 僅為離線 OpenAI chat JSONL 資料匯出工具，本系統不執行 GPU 權重 OPD 訓練）。
3. **`harness`**（缺少硬風控守衛、對帳或排程檢查）：
   * 依第 2 節開分支寫測試送 Discord 人工審批，絕不直接動 `main`。
4. **`uncertain`**（證據不足、無法單一歸因）：
   * 嚴格標記 `- [x] uncertain`，由 `job_0753_daily_report.py` 自動列入 `07:53` Discord 一頁決策日報待人工檢視；**絕不自動改動策略、風控、記憶或登記表**，且不進入 `storage/distill.jsonl`。

---

## 4. 反過擬合與禁止偷改門檻紅線

* **實驗開始後門檻只能收緊，嚴禁事後放寬。**
* **失敗實驗與多重檢定次數永久保留於 `rsi_core/registry.json`**（含 append-only `trials_count`），嚴禁刪除、歸零或覆蓋失敗紀錄。
* **防跨版本污染**：任何批次回測或統計評分必須通過 `rsi_core/rules.py` 的 `batch_from_one_release` 校驗（同一 `strategy_version`、`harness_hash`、`memory_hash`）。
* **做法 A 撮合鐵律**：嚴禁將 `prob_fill_on_limit` 改回非 0、嚴禁移除 250ms 延遲、嚴禁取消 `0.07%` 止損懲罰滑點或動態 Funding 補扣。
* **時間桶雙尺度鐵律**：單筆復盤紅線 `1R = $0.50U`（單筆尺度 `$1.00U`）；進入 `PairedIntervalSelector` 的 6h 全組合時間桶使用獨立尺度 `judge_bucket_scale_usdt = 3.00`，防止尾端截斷失明。
* **硬上限不可逾越**：Alex 拍板之風控上限（`$20U` 金絲雀 / `$80U` 凱利封頂 / `0.25` 凱利分數 / 最多 `3` 幣 / `$250U` 總曝險 / `-$30U` 日虧熔斷）已硬編碼於 `KellyLimits` / `CorrelationLimits`，嚴禁透過修改 YAML 突破。

---

## 5. 無頭呼叫安全、MCP 禁令與預算熔斷

* 無頭診斷與日報呼叫必須透過 `rsi_core/agent_bridge.py` 走 `--sandbox read-only --json --output-schema`。
* **嚴禁掛載任何 MCP Server**（避開 `openai/codex#15451`）；同時嚴禁無條件抹除使用者 `~/.codex/config.toml` 中轉設定（隔離策略由 `config/settings.yaml` 控制）。
* 每次呼叫前必過 `storage/budget_summary.json` 跨重啟硬熔斷：每日上限 **`max_daily_tokens = 300,000`** 且 **`max_daily_calls = 10`**，美元成本一律記為 `"unrecorded"`；達上限立即停呼，不得重試繞過。
* 嚴禁輸出或提交任何 API Key、Secret、Discord Token 或 `.env` 真實密鑰。
