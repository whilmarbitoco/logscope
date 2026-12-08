#!/usr/bin/env bash
# LogScope installer: sets up a virtualenv, installs LogScope (editable),
# and places a `logscope` launcher on your PATH.
#
# Usage:
#   bash scripts/install.sh [--dir DIR] [--bin-dir DIR] [--python PY] [--dev] [--no-launcher] [--config-gen] [--force]
#   curl -fsSL .../install.sh | bash   # standalone: clones the repo first
#
# Environment:
#   LOGSCOPE_HOME   where to clone when not run from a checkout (default ~/logscope)
#   LOGSCOPE_REPO   git URL to clone (default https://github.com/whilmarbitoco/logscope.git)
set -euo pipefail

REPO_URL="${LOGSCOPE_REPO:-https://github.com/whilmarbitoco/logscope.git}"
REPO_DIR=""
BIN_DIR="${HOME}/.local/bin"
PYTHON_OVERRIDE=""
DEV=0
LAUNCHER=1
CONFIG_GEN=0
FORCE=0

log() { printf '[logscope-install] %s\n' "$*"; }
die() { printf '[logscope-install] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
Usage: install.sh [--dir DIR] [--bin-dir DIR] [--python PY] [--dev] [--no-launcher]

  --dir DIR       Repository location (default: this checkout, else $LOGSCOPE_HOME or ~/logscope)
  --bin-dir DIR   Launcher directory (default: ~/.local/bin)
  --python PY     Python interpreter to use (must be >= 3.12)
  --dev           Also install development extras (pytest)
  --no-launcher   Skip creating the `logscope` launcher in --bin-dir
  --config-gen    Generate a starter logscope.json in the current directory
  --force         Overwrite an existing logscope.json with --config-gen
  -h, --help      Show this help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dir) [ $# -ge 2 ] || die "--dir needs a value"; REPO_DIR="$2"; shift 2 ;;
        --bin-dir) [ $# -ge 2 ] || die "--bin-dir needs a value"; BIN_DIR="$2"; shift 2 ;;
        --python) [ $# -ge 2 ] || die "--python needs a value"; PYTHON_OVERRIDE="$2"; shift 2 ;;
        --dev) DEV=1; shift ;;
        --no-launcher) LAUNCHER=0; shift ;;
        --config-gen) CONFIG_GEN=1; shift ;;
        --force) FORCE=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1 (see --help)" ;;
    esac
done

# --- locate or clone the repository -------------------------------------------
INITIAL_PWD="$(pwd)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
SCRIPT_REPO="$(dirname "$SCRIPT_DIR")"

if [ -z "$REPO_DIR" ]; then
    if [ -f "$SCRIPT_REPO/pyproject.toml" ]; then
        REPO_DIR="$SCRIPT_REPO"
    else
        REPO_DIR="${LOGSCOPE_HOME:-${HOME}/logscope}"
    fi
fi

# Expand a leading ~ in --dir/--bin-dir for convenience.
case "$REPO_DIR" in ~/*) REPO_DIR="${HOME}/${REPO_DIR#~/}" ;; esac
case "$BIN_DIR" in ~/*) BIN_DIR="${HOME}/${BIN_DIR#~/}" ;; esac

if [ -f "$REPO_DIR/pyproject.toml" ]; then
    log "using repository at $REPO_DIR"
elif [ -e "$REPO_DIR" ] && [ -n "$(find "$REPO_DIR" -mindepth 1 -maxdepth 1 2>/dev/null | head -1)" ]; then
    die "$REPO_DIR exists but is not a LogScope checkout (no pyproject.toml)"
else
    command -v git >/dev/null 2>&1 || die "git is required to clone LogScope but was not found"
    log "cloning $REPO_URL -> $REPO_DIR"
    mkdir -p "$(dirname "$REPO_DIR")"
    git clone --depth 1 "$REPO_URL" "$REPO_DIR"
fi
cd "$REPO_DIR"

# --- find a suitable Python (>= 3.12) ------------------------------------------
python_ok() {
    "$1" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)' >/dev/null 2>&1
}

find_python() {
    local candidates=()
    if [ -n "$PYTHON_OVERRIDE" ]; then
        candidates=("$PYTHON_OVERRIDE")
    else
        candidates=(python3.14 python3.13 python3.12 python3)
    fi
    local cand resolved
    for cand in "${candidates[@]}"; do
        if [[ "$cand" == */* ]]; then
            resolved="$cand"
        else
            resolved="$(command -v "$cand" 2>/dev/null || true)"
        fi
        [ -n "$resolved" ] && [ -x "$resolved" ] || continue
        if python_ok "$resolved"; then
            printf '%s\n' "$resolved"
            return 0
        fi
    done
    return 1
}

PYTHON_BIN="$(find_python)" || die "no Python >= 3.12 found (looked for: ${PYTHON_OVERRIDE:-python3.14 python3.13 python3.12 python3}); install Python 3.12+ or pass --python"
log "using Python: $PYTHON_BIN ($("$PYTHON_BIN" --version 2>&1))"

# --- create or reuse the virtualenv --------------------------------------------
VENV_DIR="$REPO_DIR/.venv"
if [ -x "$VENV_DIR/bin/python" ] && python_ok "$VENV_DIR/bin/python"; then
    log "reusing existing virtualenv at $VENV_DIR"
else
    if [ -e "$VENV_DIR" ]; then
        if [ -f "$VENV_DIR/pyvenv.cfg" ]; then
            log "replacing stale virtualenv at $VENV_DIR"
            rm -rf "$VENV_DIR"
        else
            die "$VENV_DIR exists but is not a virtualenv; refusing to overwrite"
        fi
    fi
    if command -v uv >/dev/null 2>&1; then
        log "creating virtualenv with uv"
        uv venv --python "$PYTHON_BIN" "$VENV_DIR"
    else
        log "creating virtualenv with python -m venv"
        "$PYTHON_BIN" -m venv "$VENV_DIR"
    fi
fi

# --- install LogScope into the virtualenv --------------------------------------
if [ "$DEV" = "1" ]; then
    INSTALL_TARGET="$REPO_DIR[dev]"
else
    INSTALL_TARGET="$REPO_DIR"
fi

if command -v uv >/dev/null 2>&1; then
    log "installing LogScope with uv pip (editable)"
    uv pip install --python "$VENV_DIR/bin/python" -e "$INSTALL_TARGET"
else
    log "installing LogScope with pip (editable)"
    "$VENV_DIR/bin/python" -m pip --version >/dev/null 2>&1 || "$VENV_DIR/bin/python" -m ensurepip --upgrade
    "$VENV_DIR/bin/python" -m pip install --upgrade pip
    "$VENV_DIR/bin/python" -m pip install -e "$INSTALL_TARGET"
fi

# --- launcher -------------------------------------------------------------------
if [ "$LAUNCHER" = "1" ]; then
    mkdir -p "$BIN_DIR"
    cat > "$BIN_DIR/logscope" <<EOF
#!/usr/bin/env bash
exec "$REPO_DIR/.venv/bin/logscope" "\$@"
EOF
    chmod +x "$BIN_DIR/logscope"
    log "launcher created: $BIN_DIR/logscope"
    case ":$PATH:" in
        *":$BIN_DIR:"*) ;;
        *) log "NOTE: $BIN_DIR is not on your PATH; add it or run $REPO_DIR/.venv/bin/logscope directly" ;;
    esac
fi

# --- verify ----------------------------------------------------------------------
VERSION="$("$VENV_DIR/bin/python" -c 'from logscope import __version__; print(__version__)')"
"$VENV_DIR/bin/logscope" --help >/dev/null

# --- optional starter config in the invocation directory ------------------------
if [ "$CONFIG_GEN" = "1" ]; then
    CONFIG_PATH="$INITIAL_PWD/logscope.json"
    if [ -f "$CONFIG_PATH" ] && [ "$FORCE" != "1" ]; then
        log "config already exists (skipping, use --force to overwrite): $CONFIG_PATH"
    else
        # NOTE: keep this template in sync with default_config_data() in src/logscope/extractors.py.
        cat > "$CONFIG_PATH" <<'JSONEOF'
{
  "_comment": "LogScope defaults for logs opened from this directory. date_order: MDY or DMY or null (auto-detect per file). reference_year: int or null (log file modification year). suppressions: field -> exact values to hide. extra_patterns: field -> regex list (capture group 1 or whole match is added to that field).",
  "date_order": null,
  "reference_year": null,
  "suppressions": {},
  "extra_patterns": {}
}
JSONEOF
        log "config generated: $CONFIG_PATH"
    fi
fi

log "LogScope $VERSION installed successfully"
log "  repo:     $REPO_DIR"
log "  venv:     $VENV_DIR"
[ "$LAUNCHER" = "1" ] && log "  launcher: $BIN_DIR/logscope"
[ "$CONFIG_GEN" = "1" ] && log "  config:   $INITIAL_PWD/logscope.json"
log "run it with: logscope /path/to/application.log"
