# <research_id>: <一句話改動摘要>（<YYYY-MM-DD>，跑之前寫死）

## 1. 為什麼做（問題證據與資料來源）
- 觸發原因（Bad Rollout 復盤 ID / 數據統計摘要）：
- 探索集（前 70%）因果路徑敏感證據（嚴禁事後條件篩選造成選擇偏差，亦嚴禁使用後 30% 盲測集調參）：
  - 精確扣費＋滑點打和勝率 $p_{\text{BE}} = L / (W + L)$：
  - 掛單成交率（含 95% Wilson CI）與 TP / SL / TTL 路徑分佈：
  - 實測勝率（含 95% Wilson CI）與單筆均淨報酬：

## 2. 方法與改動範圍
- 改動層級：`algorithm`（慢圈策略參數/邏輯） / `harness`（須走分支＋`pytest`＋Discord 批准）
- 策略版本：`strategy_version`
- 具體參數表（與 incumbent 逐項對照）：

## 3. 時間切分與鎖定配對任務（跑前寫死）
- 探索集（70%）：`<start_date> ~ <explore_end_date>`
- 盲測集（30%，鎖死不可偷看調參）：`<blind_start_date> ~ <end_date>`
- 主配對單位：不重疊 6 小時全組合時間桶（UTC `00/06/12/18`，`YYYY-MM-DD_B0..B3`）
- 鎖定時間桶數量與順序：`n = <planned_tasks>`（已寫入 `rsi_core/registry.json` `paired_tasks`）
- 時間桶映射尺度：`judge_bucket_scale_usdt = 3.00`（評分前鎖死，防止桶內多筆 PnL 超出 `±$1.00` 被截斷）
- 輔助診斷維度：`symbol × UTC day`（檢查單幣利潤集中度是否 > 60%）

## 4. 判定線（寫死，跑完只能更嚴，不能放鬆）
- **加利潤的改動（`kind="improve"`）**：
  1. `llm-honing` 的 `WinLossSelector` 或 `PairedIntervalSelector` 選中，且**無 Crossed Ends（體制漂移）**；
  2. 每筆均利不降；
  3. 最差單筆 Rollout 不更差；
  4. 最差單日 PnL 不更差；
  5. **前後兩半各自為正（Split-half positive）**；
  6. 非「零差異異常」（改參數後結果不得與舊版完全一致）。
- **降風險的改動（`kind="cut_risk"`）**：
  1. `NoRegressionSelector(0.01)` 選中且無 Crossed Ends；
  2. 最差單筆 Rollout、最差單日均不更差。
- **反跨版本污染**：候選與基準各自 100% 通過 `batch_from_one_release` 檢驗。

## 5. 未來函數與微觀結構自查
- [ ] 所有特徵（ATR、強平脈衝、深度突降）嚴格只用當下可見歷史數據。
- [ ] 探索 70% / 盲測 30% 時間切分已寫死且無洩漏。
- [ ] 做法 A 嚴格撮合：`prob_fill_on_limit = 0.0`、`queue_position = True`、回放延遲（`250 ms`）≥ 真實延遲。
- [ ] 動態 Funding（`/fapi/v1/fundingInfo` 覆蓋＋其餘預設 `8h`）與止損/TTL `0.07%` 懲罰滑點已扣減。
- [ ] 若結果好得不像真的，先查是否偷看未來或撮合漏掉延遲/滑點。

## 6. 最壞情況（Worst Case）與回滾方案
- 最壞情境描述：
- 單筆硬止損 / 日虧 `-$30U` 熔斷覆蓋確認：
- 原子回滾目標：`rsi_core/chain.py` 回滾至 `<incumbent_release_id>`。

## 7. 結果（跑完填）
- 狀態：`pending`
- 盲測集判定結論：
