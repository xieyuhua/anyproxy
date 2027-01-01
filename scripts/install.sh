#!/usr/bin/env bash
# Install anyproxy on the current host: build (if needed), install the
# autostart service, and create a default config file.
set -euo pipefail
cd "$(dirname "$0")/.."

APP="anyproxy"
OUT="${OUT:-dist}"
CONFIG_PATH="${CONFIG_PATH:-$(pwd)/config.json}"

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) exe="${OUT}/${APP}-windows-amd64.exe" ;;
  Darwin) exe="${OUT}/${APP}-darwin-$(uname -m | sed 's/x86_64/amd64/;s/arm64/arm64/')" ;;
  *) exe="${OUT}/${APP}-linux-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')" ;;
esac

if [ ! -f "$exe" ]; then
  echo "==> binary not found ($exe), building..."
  bash scripts/build.sh linux/amd64 >/dev/null || true
  # Recompute after build for non-linux hosts.
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) exe="${OUT}/${APP}-windows-amd64.exe" ;;
    Darwin) exe="${OUT}/${APP}-darwin-$(uname -m | sed 's/x86_64/amd64/;s/arm64/arm64/')" ;;
    *) exe="${OUT}/${APP}-linux-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')" ;;
  esac
fi

if [ ! -f "$CONFIG_PATH" ] && [ -f "configs/config.example.json" ]; then
  cp configs/config.example.json "$CONFIG_PATH"
  echo "==> created config: $CONFIG_PATH"
fi

echo "==> installing and starting service..."
"$exe" -service install -config "$CONFIG_PATH"
echo "==> done. admin panel: http://0.0.0.0:2323"
