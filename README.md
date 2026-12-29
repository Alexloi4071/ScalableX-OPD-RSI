# nautilus-binance-rsi (`Alexloi4071/ScalableX-OPD-RSI`)

基於 **`Nautilus Trader 1.231.0`** 與 **證據門＋記憶演化迴路（Harness & Strategy Evolution × Evidence-Gated Memory Loop）** 的 Binance USDS-M 永續合約量化交易與統計治理框架（純 CPU／零 GPU 權重在線蒸餾）。

> 最高工程規範請見 [GEMINI.md](./GEMINI.md)，專案進度與驗收標準請見 [PROGRESS.md](./PROGRESS.md)，Codex CLI 行為憲法請見 [AGENTS.md](./AGENTS.md)。

---

## 1. 核心架構與路徑硬切分

| 目錄 | 版控屬性 | 用途 |
| :--- | :--- | :--- |
| `rsi_core/` | **進 Git 版控** | 統計閘門與多重檢定防護（`statistics` 含 Deflated Sharpe Ratio / `selectors` / `judge` / `chain` / `rules`）、輕量文本治理檔案（`registry.json` 含 `trials_count`、`PLAN.md`、`commits.jsonl`、`memory/`、`memos/`、`postmortems/`、`infra_snap/`）與 Codex 無頭橋接層（`diagnosis.py`、`agent_bridge.py`）；`distill.py` 僅為離線 OpenAI chat JSONL 匯出工具（無實時訓練消費者） |
| `trading/` | **進 Git 版控** | 動態選幣、動態 Funding 與 ADL/Mark-Last 尾險追蹤（`/fapi/v1/fundingInfo` + `/fapi/v1/symbolAdlRisk`）、主網 WS 雙連線分流錄盤（`/public/stream` + `/market/stream`，`!forceOrder@arr` 嚴格過濾 UM `st=1`）、Tardis 冷啟動轉換、V1 深掛單策略、做法 A 嚴格回放與 **Immutable Harness 硬風控層（對 Codex 唯讀，內建不可逾越美元硬上限）** |
| `ops/` & `jobs/` | **進 Git 版控** | 跨平台進程管家（`supervisor.py`）、30s 看門狗（`watchdog.py`）、Discord 4 頻道控制面（`notifier_discord.py`）、純 Python 排程守護（`scheduler.py`）與 5 項每日任務（*2026-12-27 起凍結非核心新功能，待 EXP-02 驗證正邊際*） |
| `storage/` | **進 `.gitignore`** | 重型與本機運行數據：`catalog/` Parquet（Zstd 45 日保留）、`rollouts/` JSON、`state.db`（SQLite WAL）、`budget_summary.json`、`distill.jsonl`、`logs/`、`backups/` |

---

## 2. 三階段環境流轉（開發 → 本地 Windows 驗證 → GCP 東京 24/7）

### 階段一：Antigravity Linux Remote Devbox（寫碼與單元測試）

```bash
chmod +x init_project.sh
./init_project.sh
uv run pytest -v
```

> 若 devbox 連 `fapi.binance.com` 受地區 IP 限制（HTTP 451），開發期可直連 Tardis 每月 1 號免費全量樣本、`data.binance.vision`（僅 `klines`/`aggTrades`，嚴禁誤用 `bookDepth`）與全套離線 Mock 測試驗證。

---

### 階段二：先拉回本地 Windows 10/11 (64-bit) 實跑驗證

在推送上雲前，請務必先於本地 Windows 原生環境完成以下 5 項實測：

1. **將 `storage/` 加入 Windows Defender 排除清單**（避免即時掃描鎖住 SQLite WAL 與高頻 Parquet 落盤）。
2. **一鍵建立 Python 3.13 環境並執行五合一探測**：
   ```powershell
   git clone https://github.com/Alexloi4071/ScalableX-OPD-RSI.git
   cd ScalableX-OPD-RSI
   powershell -ExecutionPolicy Bypass -File .\init_project.ps1
   ```
3. **建立 `.env`（嚴禁提交至 Git）**：
   ```powershell
   Copy-Item .env.example .env
   ```
   填入你的 15 個環境變數：
   * Binance 主網 API Key（**僅勾選「啟用讀取」HMAC-SHA256，嚴禁開交易與提領**）
   * Discord Bot Token、Guild ID、管理員 User ID 與 4 條頻道 Webhook（`#日報-daily-report`、`#警報與熔斷-alerts`、`#成交與復盤-rollouts`、`#平台變更-infra-watch`）
   * `REEF_URL` 留空（`rsi_core/reef_client.py` 保持 23 行空轉）
4. **實測本地 `codex-cli 0.178.0` 中轉相容與無 MCP 旗標**：
   ```powershell
   codex --version
   codex exec --help
   uv run python scripts/probe_env.py --test-codex-exec
   ```
   * 本專案預設 `codex_bridge.isolation_mode: "preserve_user_config"`，**絕不無條件硬塞 `--ignore-user-config` / `--ignore-rules`**，以保護你的 `~/.codex/config.toml` 中轉充費式 API 設定。
   * 依 `codex exec --help` 實測結果，將停用 MCP 的確切旗標（或改用專屬純淨 `project_codex_home`）寫入 `config/settings.yaml` 的 `codex_bridge.mcp_disable_args`。
   * 跨重啟硬熔斷帳本位於 `storage/budget_summary.json`：美元固定記 `"unrecorded"`，硬上限為 **`max_daily_tokens = 300,000`** 與 **`max_daily_calls = 10`**。
5. **驗證主網 WS 錄盤、影子盤與 Discord 一鍵審批重啟**：
   ```powershell
   uv run pytest -v
   uv run python -m trading.data.live_recorder
   uv run python -m trading.nodes.run_sandbox
   ```
   並於 Discord 測試 `/status`、`/pause`、`/kill`、`/registry` 及 `[批准合併並重啟]` 按鈕經 `ops/supervisor.py` 觸發 `pytest → git merge → 優雅重啟`。

---

### 階段三：穩定後遷移至 GCP 東京 Ubuntu 24.04 LTS（24/7 運行）

> **地區禁令**：嚴禁選擇美國機房（Binance 封鎖美國 IP）。首選 **`asia-northeast1`（東京，延遲 1–5 ms）**，次選 `asia-east1`（台灣）。推薦規格：`e2-standard-2`（2 vCPU / 8 GB RAM / 100 GB Balanced SSD）。

1. **初始化環境**：
   ```bash
   git clone https://github.com/Alexloi4071/ScalableX-OPD-RSI.git
   cd ScalableX-OPD-RSI
   cp .env.example .env && nano .env
   chmod +x init_project.sh && ./init_project.sh
   uv run pytest -v
   ```
2. **安裝 `systemd` 守護服務與 Discord `systemctl` 最小權限規則（GCP 實機尚未驗證，部署後必測）**：
   ```bash
   sudo cp ops/systemd/nautilus-rsi-*.service /etc/systemd/system/
   # Discord Bot 在 NoNewPrivileges=true 下呼叫 systemctl restart nautilus-rsi-engine 必須安裝 polkit 規則
   # （注意：NoNewPrivileges=true 會阻擋 setuid sudo，因此建議用 polkit 而非 sudoers；未裝此規則非互動重啟必失敗）
   sudo cp ops/systemd/50-nautilus-rsi-discord.rules.example /etc/polkit-1/rules.d/50-nautilus-rsi-discord.rules
   sudo chmod 644 /etc/polkit-1/rules.d/50-nautilus-rsi-discord.rules
   sudo systemctl daemon-reload
   sudo systemctl restart polkit
   sudo systemctl enable --now nautilus-rsi-recorder nautilus-rsi-engine nautilus-rsi-scheduler nautilus-rsi-watchdog nautilus-rsi-discord
   sudo systemctl status nautilus-rsi-recorder nautilus-rsi-engine nautilus-rsi-scheduler nautilus-rsi-watchdog nautilus-rsi-discord
   ```
   * `nautilus-rsi-discord.service` 維持 `ProtectSystem=strict` 且 `ReadWritePaths=/home/ubuntu/ScalableX-OPD-RSI`，讓 `[批准合併並重啟]` 可在工作樹內執行 `git merge --no-commit`、`pytest`、`git commit` 與 `git merge --abort`，同時鎖定其餘系統路徑唯讀。若改用 `sudoers` 方案，則必須移除 `NoNewPrivileges=true` 並於 `/etc/sudoers.d/nautilus-rsi-discord` 僅開放 `ubuntu ALL=(root) NOPASSWD: /usr/bin/systemctl restart nautilus-rsi-engine.service`（較不建議）。
   * **最小密鑰權限重要須知（誠實揭露 `EnvironmentFile=` 行為）**：5 份 `ops/systemd/*.service` 中，**僅 `nautilus-rsi-recorder.service` 完全不載入任何 `EnvironmentFile=`（真正零密鑰）**；其餘 4 份（`engine`/`discord`/`watchdog`/`scheduler`）均包含專屬 `EnvironmentFile=-/.../.env.<service>` 以及回退 `EnvironmentFile=-/.../.env`。若直接在 GCP 機房留存單一總 `.env`，該 4 個服務都會同時載入全部密鑰。**生產部署必須手動將密鑰拆分至 `.env.engine` / `.env.discord` / `.env.watchdog` / `.env.scheduler`（皆 `chmod 600`）並刪除總 `.env`**，方能達成各服務獨立的最小密鑰權限。
   * 確認連續 7 日零人工介入正常產出（尚未於實機完成 F2 驗證）：
     * `00:05 UTC` 動態選幣
     * `03:10 CST` 凱利重算（唯一升倉窗口）
     * `07:40 CST` `whip.py` 五項硬檢查（寫入 `rsi_core/memos/YYYY-MM-DD.md`）
     * `07:53 CST` 雙版日報（Discord 一頁決策版含 `[x] uncertain` 清單 ＋ 本地 `YYYY-MM-DD_audit.md`）
     * `08:05 CST` `infra_watch.py` 監控 Binance Changelog
     * 每 5 分鐘掃描未復盤超 `1.0R (-$0.50U)` Bad Rollout

---

## 3. 臨轉微額真錢前 1 日驗收（Stage 2 Testnet Check）

> 嚴禁使用 Testnet 數據做策略研究或回測；僅於頭 2–4 週 Shadow Paper 穩定且準備切入微額金絲雀實盤前 1 日，執行一次 API 行為核對：

```bash
export BINANCE_TESTNET_API_KEY="你的_testnet_key"
export BINANCE_TESTNET_API_SECRET="你的_testnet_secret"
uv run python -m trading.nodes.run_testnet_check --symbol BTCUSDT --qty 0.002
```

腳本硬鎖定 `https://testnet.binancefuture.com`（拒絕主網網址），一次驗證：`1x ISOLATED`、Post-Only `GTX` 觸價拒單與安全退檔重試、撤單、`positionRisk`/`openOrders` 對帳，以及 `/kill` 緊急撤單平倉。

---

## 4. GCP 90 天試用到期退路：10 分鐘一鍵備份與 VPS 遷移

自第 1 天起可隨時執行線上熱備份（不需停機，使用 SQLite 官方線上 WAL Backup API ＋ 全檔 SHA-256 校驗清單；可透過 `--hmac-env BACKUP_HMAC_KEY` 產出帶 HMAC 簽名清單）：

```bash
# 1. 在原主機打包 SQLite WAL + Parquet + Rollouts + rsi_core 治理狀態（建議加 HMAC 簽名）
export BACKUP_HMAC_KEY="你的高熵備份金鑰"
uv run python scripts/backup_state.py backup --root . --out-dir storage/backups --hmac-env BACKUP_HMAC_KEY

# 2. 停機後將壓縮檔 scp 至新 VPS，驗證清單與簽名並明確確認覆寫（若還原含 config/risk_limits.yaml 必須提供 --hmac-env 或 --expected-manifest-sha256）
uv run python scripts/backup_state.py restore /path/to/nautilus_rsi_backup_YYYYMMDD_HHMMSS.tar.gz \
  --target . --confirm-restore --hmac-env BACKUP_HMAC_KEY
# 若確認舊引擎已停止但殘留過期 PID 鎖，須由運維人員明確附加 --clear-stale-lock（絕不自動亂清）
uv run pytest -v
```

---

## 5. 常用指令速查

| 任務 | 指令 |
| :--- | :--- |
| 全套防回歸單元測試 | `uv run pytest -v` |
| 離線零連網重算 `PLAN.md` 盲測證據 | `uv run python scripts/verify_plan_blind.py` |
| 五合一環境與 Nautilus API 內省 | `uv run python scripts/probe_env.py` |
| 手動執行 03:10 凱利重算 | `uv run python -m jobs.job_0310_recalc_size` |
| 手動執行 07:40 Whip 自查 | `uv run python -m jobs.job_0740_nudge` |
| 手動執行 07:53 雙版日報 | `uv run python -m jobs.job_0753_daily_report` |
| 手動執行 08:05 Changelog 監控 | `uv run python -m jobs.job_infra_watch` |
| 手動掃描未復盤 Bad Rollout | `uv run python -m jobs.job_bad_rollout_review` |
| 一鍵熱備份狀態 | `uv run python scripts/backup_state.py backup` |

---

## 真錢部署前置安全清單（Class B — 未關閉 / Deployment-Gated）

在任何真錢放行（將 `config/risk_limits.yaml` 之 `live_capital_unlocked` 改為 `true`）之前，所有屬於**同 UID／同檔案系統權限邊界（Class B）**之未關閉項目（`#38`、`#13`、`#12`、`#28`、`#29`）必須於目標 Windows／GCP 主機完成 OS 與基礎設施級隔離驗收，詳見：

- [`docs/PRE_LIVE_SECURITY_PREREQUISITES.md`](docs/PRE_LIVE_SECURITY_PREREQUISITES.md)

