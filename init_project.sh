#!/usr/bin/env bash
# ==============================================================================
# nautilus-binance-rsi Phase 1 Linux / Remote Devbox / GCP 一鍵初始化腳本
# 用法 (於倉庫根目錄執行):
#   bash ./init_project.sh
# ==============================================================================

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

echo "=== [1/5] 建立完整專案目錄結構 ==="

DIRS=(
    "config"
    "rsi_core"
    "rsi_core/memory"
    "rsi_core/memos"
    "rsi_core/postmortems"
    "rsi_core/infra_snap"
    "rsi_core/templates"
    "trading"
    "trading/data"
    "trading/strategies"
    "trading/harness"
    "trading/nodes"
    "ops"
    "jobs"
    "scripts"
    "tests"
    "storage"
    "storage/catalog"
    "storage/rollouts"
    "storage/logs"
)

for d in "${DIRS[@]}"; do
    if [ ! -d "$d" ]; then
        mkdir -p "$d"
        echo "  + Created: $d"
    fi
done

PKG_DIRS=(
    "rsi_core"
    "trading"
    "trading/data"
    "trading/strategies"
    "trading/harness"
    "trading/nodes"
    "ops"
    "jobs"
)

for p in "${PKG_DIRS[@]}"; do
    if [ ! -f "$p/__init__.py" ]; then
        touch "$p/__init__.py"
    fi
done

echo "=== [2/5] 檢查 .env 與 Git 初始化 ==="
if [ ! -f ".env" ] && [ -f ".env.example" ]; then
    cp ".env.example" ".env"
    echo "  + 已由 .env.example 建立本地 .env (請稍後私下填入必要金鑰)"
fi

if [ ! -d ".git" ]; then
    if command -v git >/dev/null 2>&1; then
        git init >/dev/null
        echo "  + 已初始化本地 Git 倉庫"
    else
        echo "  ! 未偵測到 git，請先安裝 git"
    fi
fi

echo "=== [3/5] 檢查並安裝 uv (Python 套件與環境隔離工具) ==="
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
if ! command -v uv >/dev/null 2>&1; then
    echo "  ! 未找到 uv，正在使用官方腳本安裝 uv..."
    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
fi
uv --version

echo "=== [4/5] 建立獨立 Python 3.13 虛擬環境並安裝依賴 ==="
uv venv --python 3.13
uv sync --extra dev

echo "=== [5/5] 執行 Phase 1 實機環境探測 (probe_env.py) ==="
uv run python scripts/probe_env.py "$@"

echo ""
echo "================================================================="
echo "Phase 1 Linux 初始化與探測完成！"
echo "完整報告已輸出至: storage/phase1_probe_report.json"
echo "================================================================="
