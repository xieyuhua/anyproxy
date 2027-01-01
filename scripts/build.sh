#!/usr/bin/env bash
# One-click multi-platform build for anyproxy.
#
# Usage:
#   ./scripts/build.sh                 # build all default targets
#   ./scripts/build.sh all             # build every target below
#   ./scripts/build.sh linux/amd64     # specific target(s)
#   ./scripts/build.sh install         # install+start autostart service on this host
#   ./scripts/build.sh uninstall       # remove the autostart service
#
# Env:
#   VERSION  version tag injected into binary (default: git describe or dev)
#   OUT      output directory (default: dist)
#   SKIP_UI  1 to reuse prebuilt Vue assets in internal/admin/static
set -euo pipefail

cd "$(dirname "$0")/.."

APP="anyproxy"
PKG="./cmd/anyproxy"
VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
OUT="${OUT:-dist}"
LDFLAGS="-s -w -X main.version=${VERSION}"
UI_DIR="internal/admin/static"

# Default target set; pass "all" for everything.
DEFAULT_TARGETS=("linux/amd64" "linux/arm64" "windows/amd64" "darwin/amd64" "darwin/arm64")
ALL_TARGETS=(
  "linux/amd64" "linux/arm64" "linux/arm" "linux/386"
  "windows/amd64" "windows/arm64"
  "darwin/amd64" "darwin/arm64"
)

log() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
}

# --- Autostart service management (current platform) ---
do_service() {
  local action="$1"
  local exe=""
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) exe="${OUT}/${APP}-windows-amd64.exe" ;;
    Darwin) exe="${OUT}/${APP}-darwin-$(uname -m | sed 's/x86_64/amd64/;s/arm64/arm64/')" ;;
    Linux) exe="${OUT}/${APP}-linux-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')" ;;
  esac
  [ -f "$exe" ] || die "binary not found: $exe (run ./scripts/build.sh first)"
  log "service ${action}: ${exe}"
  "$exe" -service "$action" -config "$(pwd)/config.json"
}

case "${1:-}" in
  install|uninstall)
    do_service "$1"
    exit 0
    ;;
  -h|--help|help)
    usage
    exit 0
    ;;
esac

TARGETS=()
if [ "$#" -eq 0 ]; then
  TARGETS=("${DEFAULT_TARGETS[@]}")
else
  for t in "$@"; do
    if [ "$t" = "all" ]; then
      TARGETS+=("${ALL_TARGETS[@]}")
    else
      TARGETS+=("$t")
    fi
  done
fi

# Always build the Vue admin UI first; the output is embedded into every
# binary via //go:embed in internal/admin.
if [ "${SKIP_UI:-0}" = "1" ]; then
  log "skipping Vue admin UI build (SKIP_UI=1)"
  [ -f "${UI_DIR}/index.html" ] || die "prebuilt Vue assets missing: ${UI_DIR}/index.html"
elif command -v npm >/dev/null 2>&1 && [ -f web/package.json ]; then
  log "building Vue admin UI -> ${UI_DIR}"
  if [ -f web/package-lock.json ]; then
    (cd web && npm ci --silent) || die "npm ci failed"
  else
    (cd web && npm install --no-audit --no-fund --silent) || die "npm install failed"
  fi
  (cd web && npm run build --silent) || die "Vue admin UI build failed"
  [ -f "${UI_DIR}/index.html" ] || die "Vue build produced no ${UI_DIR}/index.html"
  log "Vue static assets built and embedded"
else
  if [ -f "${UI_DIR}/index.html" ]; then
    log "WARN: npm not found, reusing prebuilt Vue assets in ${UI_DIR}"
  else
    die "npm is required to build the Vue admin UI (install Node.js) or prebuild with SKIP_UI=1"
  fi
fi

mkdir -p "$OUT"
log "building ${APP} ${VERSION}"
log "targets: ${TARGETS[*]}"

for target in "${TARGETS[@]}"; do
  goos="${target%%/*}"
  goarch="${target##*/}"
  [ -n "$goos" ] && [ -n "$goarch" ] || die "invalid target: $target"

  ext=""
  [ "$goos" = "windows" ] && ext=".exe"
  name="${APP}-${goos}-${goarch}${ext}"

  log "GOOS=${goos} GOARCH=${goarch} -> ${OUT}/${name}"
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
    go build -trimpath -ldflags "$LDFLAGS" -o "${OUT}/${name}" "$PKG" || die "build failed: $target"

  # Package a tarball/zip alongside the binary.
  if [ "$goos" = "windows" ]; then
    (cd "$OUT" && cp "../configs/config.example.json" . 2>/dev/null || true
     [ -f configs/config.example.json ] && zip -q -r "${name%.exe}.zip" "$name" configs/config.example.json || true)
  else
    (cd "$OUT" && tar czf "${APP}-${goos}-${goarch}.tar.gz" "$name" 2>/dev/null || true)
  fi
done

# Generate checksums.
(cd "$OUT" && if command -v sha256sum >/dev/null 2>&1; then
  sha256sum ${APP}-* > checksums.txt
elif command -v shasum >/dev/null 2>&1; then
  shasum -a 256 ${APP}-* > checksums.txt
fi) || true

log "done. artifacts in ${OUT}/"
ls -lh "$OUT" 2>/dev/null || true
