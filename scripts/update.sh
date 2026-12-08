#!/usr/bin/env bash
# LogScope updater: fast-forward the checkout to origin, then refresh the
# installation (virtualenv dependencies + launcher) via scripts/install.sh.
#
# Usage:
#   bash scripts/update.sh [--dir DIR] [--check] [--force] [--test]
#
#   --check   fetch and report whether an update is available, without applying it
#   --force   proceed even with a dirty working tree (local edits may block the pull)
#   --test    run the test suite after updating (requires dev extras installed)
set -euo pipefail

REPO_DIR=""
CHECK_ONLY=0
FORCE=0
RUN_TESTS=0

log() { printf '[logscope-update] %s\n' "$*"; }
die() { printf '[logscope-update] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
Usage: update.sh [--dir DIR] [--check] [--force] [--test]

  --dir DIR   Repository location (default: this checkout, else $LOGSCOPE_HOME or ~/logscope)
  --check     Fetch and report update availability without applying changes
  --force     Proceed despite a dirty working tree
  --test      Run pytest after a successful update (if installed)
  -h, --help  Show this help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dir) [ $# -ge 2 ] || die "--dir needs a value"; REPO_DIR="$2"; shift 2 ;;
        --check) CHECK_ONLY=1; shift ;;
        --force) FORCE=1; shift ;;
        --test) RUN_TESTS=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1 (see --help)" ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
SCRIPT_REPO="$(dirname "$SCRIPT_DIR")"
if [ -z "$REPO_DIR" ]; then
    if [ -f "$SCRIPT_REPO/pyproject.toml" ]; then
        REPO_DIR="$SCRIPT_REPO"
    else
        REPO_DIR="${LOGSCOPE_HOME:-${HOME}/logscope}"
    fi
fi
case "$REPO_DIR" in ~/*) REPO_DIR="${HOME}/${REPO_DIR#~/}" ;; esac

command -v git >/dev/null 2>&1 || die "git is required but was not found"
[ -d "$REPO_DIR/.git" ] || die "$REPO_DIR is not a git checkout; run scripts/install.sh first"
cd "$REPO_DIR"

BRANCH="$(git branch --show-current)"
[ -n "$BRANCH" ] || die "detached HEAD; check out a branch before updating"
REMOTE="$(git rev-parse --abbrev-ref --symbolic-full-name '@{u}' 2>/dev/null || true)"
[ -n "$REMOTE" ] || die "branch $BRANCH has no upstream; cannot determine update source"

BEFORE="$(git rev-parse --short HEAD)"

if [ "$CHECK_ONLY" != "1" ] && [ "$FORCE" != "1" ] && [ -n "$(git status --porcelain)" ]; then
    die "working tree has uncommitted changes; commit/stash them or re-run with --force"
fi

log "fetching origin (branch: $BRANCH)"
git fetch origin

if [ "$(git rev-parse HEAD)" = "$(git rev-parse "$REMOTE")" ]; then
    log "already up to date at $BEFORE"
    exit 0
fi

AHEAD_COUNT="$(git rev-list --count "$REMOTE"..HEAD)"
BEHIND_COUNT="$(git rev-list --count HEAD.."$REMOTE")"

if [ "$CHECK_ONLY" = "1" ]; then
    if [ "$BEHIND_COUNT" -gt 0 ]; then
        log "update available: $BEHIND_COUNT commit(s) behind $REMOTE (ahead: $AHEAD_COUNT)"
        git log --oneline "HEAD..$REMOTE" | head -20
    else
        log "no update available (ahead: $AHEAD_COUNT)"
    fi
    exit 0
fi

if [ "$AHEAD_COUNT" -gt 0 ]; then
    die "local branch is ahead of $REMOTE and also behind it (diverged); resolve manually before updating"
fi

log "fast-forwarding $BEFORE -> updating from $REMOTE"
if ! git pull --ff-only origin "$BRANCH"; then
    die "fast-forward pull failed (see git output above); resolve manually"
fi
AFTER="$(git rev-parse --short HEAD)"
log "updated: $BEFORE -> $AFTER"

# Refresh the installation (deps + launcher) from the updated checkout.
if [ -f "$REPO_DIR/scripts/install.sh" ]; then
    log "refreshing installation"
    bash "$REPO_DIR/scripts/install.sh" --dir "$REPO_DIR"
else
    log "WARNING: scripts/install.sh not found in updated checkout; dependencies not refreshed"
fi

if [ "$RUN_TESTS" = "1" ]; then
    if [ -x "$REPO_DIR/.venv/bin/pytest" ]; then
        log "running test suite"
        "$REPO_DIR/.venv/bin/python" -m pytest -q
    else
        log "pytest not installed in .venv (install with --dev); skipping tests"
    fi
fi

log "update complete at $AFTER"
