# 真錢部署安全前置清單（Class B Threat-Model Prerequisites）

> **治理狀態聲明（2026-12-29 拍板）**
> 本文件列出所有屬於 **Class B（同 UID／同檔案系統權限邊界限制）** 的安全殘口。
> 依使用者威脅模型裁決：**Class A（應用層邏輯缺陷）已於 `Batch 1e+2d` 與 `Batch 1f+2e`（`ab56094`）完成修補並通過獨立覆驗，防偽安全線正式封版；Class B 無法在單一非特權同檔案系統行程內徹底消滅，一律列為「未關閉（OPEN / DEPLOYMENT-GATED）」真錢部署前置條件，嚴禁標記為「已關閉 / FIXED」**。
>
> 在以下所有 Class B 前置項目於目標部署主機（本地 Windows 驗證機 / GCP 東京 Ubuntu 24.04 主機）實際落地並逐項驗收前，`config/risk_limits.yaml` 之 `live_capital_unlocked` **必須維持 `false`**，嚴禁放行真錢。

---

## 威脅模型切分原則

| 分類 | 定義 | 處置方式 | 狀態 |
| :--- | :--- | :--- | :--- |
| **Class A（應用層邏輯缺陷）** | 應用碼自身可確定性攔截之驗證漏口、無簽名旁路、預設值退化、輸入過濾缺口或容器解析缺陷。 | 於 `Batch 1e+2d` 及 `Batch 1f+2e`（`ab56094`）以程式碼修補並補齊對抗測試。 | 已通過覆驗並封版（防偽線不再開新批次） |
| **Class B（同 UID / 同檔案系統限制）** | 攻擊者擁有與交易／治理進程**相同 OS UID** 且可讀寫整個本地檔案系統（含 workspace 外家目錄）時，跨重啟同時刪除／回滾「資料檔＋外部錨點＋密鑰檔」或破壞 `.git/objects` 不可逆操作。 | **不可透過純 Python 單進程邏輯根治**；改列本清單為 OS／基礎設施強制前置門檻。 | **OPEN（未關閉 — 真錢前置硬閘門）** |

---

## Class B 逐項真錢部署前置清單（全數 OPEN — 放行真錢前必驗）

### B-1. `#38` — Rollout SQLite 帳本與外部單調錨點跨重啟全清／快照回滾
- **未關閉殘口（同檔案系統限制）**：
  - 同 UID 行程在跨進程重啟間同時刪除 `storage/state.db` 與外部單調錨點 `rollout_anchor_*.json`，或將兩者同時回滾至較早之有效備份快照，單機 Python 行程啟動時無從察覺。
- **現有應用層緩解**：
  - `RolloutLogger.log_rollout()` 於 `BEGIN IMMEDIATE` 內「先寫外部 HMAC 錨點再 `COMMIT`」、每行具外部密鑰鏈式 HMAC、append 前驗全鏈與外部錨、`audit_rollouts_from_db()` 無條件 fail-closed（已移除無簽名 `CLOSING` 例外）、行程內高水位追蹤阻斷同行程全清。
- **真錢放行前必達基礎設施條件（Checklist）**：
  - [ ] 外部錨點目錄（`RSI_REGISTRY_ANCHORS_DIR`）與 HMAC 密鑰移出交易帳號可刪除權限範圍（Linux 以獨立特權 helper / `systemd` credential + `chattr +a` 或 append-only 遠端 WORM 寫入；Windows 以專用服務帳號 ACL 鎖定僅附加／不可刪改）。
  - [ ] 每日備份（`scripts/backup_state.py`）推送至啟用 **Object Lock / Retention Policy（不可覆寫／不可刪除）** 之遠端儲存桶（如 GCP Cloud Storage Bucket Lock），並由獨立監控比對 `row_count` 與 `tail_row_hmac` 單調遞增。

### B-2. `#13` — 外部 HMAC 密鑰檔與 ReleaseChain WAL 外部頭錨點跨重啟雙刪
- **未關閉殘口（同檔案系統限制）**：
  - 同一 OS UID 仍可讀取 `registry_hmac.key`（因進程本身需驗證 HMAC），亦可於跨重啟時同時刪除 `rsi_core/commits.jsonl` 與外部 WAL 頭錨點 `release_chain_head_*.json` 以重建創世鏈。
- **現有應用層緩解**：
  - 密鑰強制位於 workspace 外、`0600` 權限與 symlink 檢查、最小 16 bytes、`O_EXCL` 寫入、懶載入 `DEFAULT_REGISTRY_HMAC_KEY_PATH`、取消缺錨自動重錨（缺外部頭錨點一律 fail-closed）。
- **真錢放行前必達基礎設施條件（Checklist）**：
  - [ ] Linux 生產主機使用 `systemd` `LoadCredential=`（`/run/credentials/...` 僅記憶體掛載、root 持有來源檔）或 GCP Secret Manager 注入密鑰；Windows 使用專用服務帳戶＋DPAPI/ACL 保護，禁止一般互動 Shell 讀取。
  - [ ] `rsi_core/commits.jsonl` 每次 `publish`／`rollback` 同步鏡像摘要至遠端受保護分支或 WORM 日誌（如 GCP Cloud Logging），開機對帳驗證遠端最後一筆 `wal_hmac`。

### B-3. `#12` — 實驗登記表（`registry.json`）與路徑／譜系雙外部錨點跨重啟全清
- **未關閉殘口（同檔案系統限制）**：
  - 同 UID 攻擊者在跨重啟時同時刪除 `rsi_core/registry.json`、對應路徑錨點 `registry_trials_*.json` 與譜系錨點 `registry_trials_lineage_*.json`（或換入另一把外部 HMAC 密鑰），可於本機繞過歷史 `trials_count` 累計。
- **現有應用層緩解**：
  - `DEFAULT_REGISTRY_PATH` 絕對路徑錨定 repo、所有分支強制檢核 canonical registry 存在、路徑無關譜系錨點防複製裁剪與防 remap 覆寫、先寫外部錨再覆寫 `registry.json`。
- **真錢放行前必達基礎設施條件（Checklist）**：
  - [ ] GitHub `origin/main` 啟用 **Branch Protection（禁止 force-push、禁止刪除、需審核）**，並於 CI／發版閘門比對 `rsi_core/registry.json` 之 `total_trials` 相對於 `origin/main` 嚴格單調不減。
  - [ ] 外部錨點與密鑰受限於獨立特權帳號／遠端 WORM 存證，交易或研究腳本無法刪除既有錨點。

### B-4. `#28` — Codex 寫模式沙盒對 `.git` 外移與 `.git/objects` 不可逆刪除
- **未關閉殘口（同檔案系統限制）**：
  - 若 Codex 子行程與宿主 repo 共享同一 OS UID 且對 repo 上層目錄及 `.git/objects` 具寫刪權限，子行程可將 `.git` 移至 repo 外部（含 repo 同層 sibling 目錄）或直接刪除既有 loose objects；雖系統於 post-run 稽核會偵測並回報 `UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY`，但同檔案系統下無法自動復原已外移或刪除之原檔。
- **現有應用層緩解**：
  - 預先拒絕 worktree、`.git` 及 `.git/objects` 內既有 hardlink／外部 symlink、`.git/objects` 全檔 SHA-256 內容雜湊防同尺寸竄改、回滾時自動清除新寫入之 object／secret blob、監控 `.git` 全部子目錄（含 `logs/**` 與任意新建子目錄）。
- **真錢放行前必達基礎設施條件（Checklist）**：
  - [ ] 任何 `propose_patch_on_branch`（`--sandbox workspace-write`）只允許在**一次性隔離 clone／容器／獨立低權限 OS 使用者**中執行，絕不直接對線上交易執行中之生產倉庫目錄執行寫模式。
  - [ ] 生產交易執行目錄以唯讀權限掛載程式碼（交易進程不可改寫 `.git` 與程式碼樹），僅可寫入 `storage/`。

### B-5. `#29` — Codex 每日預算帳本＋雙錨點跨重啟三檔全刪
- **未關閉殘口（同檔案系統限制）**：
  - 同 UID 攻擊者在全新進程啟動前同時刪除 `storage/budget_summary.json`、`.budget_summary.json.anchor` 與 workspace 外 `budget_anchor_*.json` 三個檔案，本機單純讀檔會視作當日未消耗。
- **現有應用層緩解**：
  - `BudgetLedger` 信任根移出 `__dict__` 至閉包私有 `WeakKeyDictionary`（防同時改寫 `caps/_init_caps`、`path/_init_path`、`_clock_fn`、`_hmac_key`）、防偽造未來／過舊過去／倒撥／快轉 `clock_fn`、`CodexBridgeConfig` 雙層校驗每日與單次呼叫上限、雙 HMAC 錨點（含 active reservations）。
- **真錢放行前必達基礎設施條件（Checklist）**：
  - [ ] 於中轉 API 閘道／供應商後台設定**獨立硬性每日 Token／呼叫次數上限（對應 `<= 300,000 tokens/day` 與 `<= 10 calls/day`）** 作為伺服器端最終防線，不單靠本機檔案計數。
  - [ ] 外部預算錨點目錄受獨立 OS 權限保護（禁止交易／診斷行程刪除檔案）。

---

## 真錢放行簽核備註

- 本清單全部 5 項（`B-1`～`B-5`）目前狀態均為 **`OPEN（未關閉）`**，不可宣告已關閉。
- 影子盤（`sandbox`）與離線回測可於現況下繼續運行，但**切換至任何真實資金（包含 `$20U` 金絲雀）前，必須先完成 B-1 至 B-5 全部勾選並保留實機驗收紀錄**。
