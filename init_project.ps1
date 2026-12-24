# ==============================================================================
# nautilus-binance-rsi Phase 1 Windows 一鍵初始化腳本
# 用法 (於倉庫根目錄 PowerShell 執行):
#   powershell -ExecutionPolicy Bypass -File .\init_project.ps1
# ==============================================================================

$ErrorActionPreference = "Stop"

Write-Host "=== [1/5] 建立完整專案目錄結構 ===" -ForegroundColor Cyan

$dirs = @(
    "config",
    "rsi_core",
    "rsi_core/memory",
    "rsi_core/memos",
    "rsi_core/postmortems",
    "rsi_core/infra_snap",
    "rsi_core/templates",
    "trading",
    "trading/data",
    "trading/strategies",
    "trading/harness",
    "trading/nodes",
    "ops",
    "jobs",
    "scripts",
    "tests",
    "storage",
    "storage/catalog",
    "storage/rollouts",
    "storage/logs"
)

foreach ($d in $dirs) {
    if (-not (Test-Path $d)) {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        Write-Host "  + Created: $d" -ForegroundColor DarkGray
    }
}

# 建立 Python package 標記 __init__.py
$pkgDirs = @(
    "rsi_core",
    "trading",
    "trading/data",
    "trading/strategies",
    "trading/harness",
    "trading/nodes",
    "ops",
    "jobs"
)

foreach ($p in $pkgDirs) {
    $initFile = Join-Path $p "__init__.py"
    if (-not (Test-Path $initFile)) {
        New-Item -ItemType File -Path $initFile -Force | Out-Null
    }
}

Write-Host "=== [2/5] 檢查 .env 與 Git 初始化 ===" -ForegroundColor Cyan
if (-not (Test-Path ".env") -and (Test-Path ".env.example")) {
    Copy-Item ".env.example" ".env"
    Write-Host "  + 已由 .env.example 建立本地 .env (請稍後私下填入必要金鑰)" -ForegroundColor Yellow
}

if (-not (Test-Path ".git")) {
    if (Get-Command git -ErrorAction SilentlyContinue) {
        git init | Out-Null
        Write-Host "  + 已初始化本地 Git 倉庫" -ForegroundColor Green
    } else {
        Write-Host "  ! 未偵測到 git，稍後請安裝 Git for Windows (雙迴圈版本管理必需)" -ForegroundColor Red
    }
}

Write-Host "=== [3/5] 檢查並安裝 uv (Python 套件與環境隔離工具) ===" -ForegroundColor Cyan
if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Write-Host "  ! 未找到 uv，正在使用官方腳本安裝 uv..." -ForegroundColor Yellow
    powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
    $env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")
}
uv --version

Write-Host "=== [4/5] 建立獨立 Python 3.13 虛擬環境並安裝依賴 ===" -ForegroundColor Cyan
uv venv --python 3.13
uv sync --extra dev

Write-Host "=== [5/5] 執行 Phase 1 實機環境探測 (probe_env.py) ===" -ForegroundColor Cyan
uv run python scripts/probe_env.py

Write-Host ""
Write-Host "=================================================================" -ForegroundColor Green
Write-Host "Phase 1 初始化與探測完成！" -ForegroundColor Green
Write-Host "1. 重要提醒：請把本目錄下的 storage\ 資料夾加入防毒軟件排除清單，" -ForegroundColor Yellow
Write-Host "   避免實時掃描鎖死 Parquet 與 SQLite 檔案。" -ForegroundColor Yellow
Write-Host "2. 測試 Codex CLI 中轉無頭呼叫可執行：" -ForegroundColor Cyan
Write-Host "   uv run python scripts/probe_env.py --test-codex-exec" -ForegroundColor White
Write-Host "3. 完整探測報告已輸出至 storage\phase1_probe_report.json。" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Green
