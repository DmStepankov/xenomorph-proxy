#!/bin/bash
# build.sh — кросс-сборка proxy hub для всех целевых платформ.
# Использование: ./scripts/build.sh          (бинарники в dist/)
# Версия: major.minor — отсюда (конфиг сборки); build number — автоинкремент
# (число коммитов в HEAD).
set -euo pipefail
cd "$(dirname "$0")/.."

MAJOR=0
MINOR=0
BUILD=$(git rev-list --count HEAD 2>/dev/null || echo 0)
VERSION="$MAJOR.$MINOR.$BUILD"
OUT="dist"
mkdir -p "$OUT"

TARGETS=(
    "darwin/arm64"
    "darwin/amd64"
    "linux/amd64"
    "linux/arm64"
    "windows/amd64"
)

for t in "${TARGETS[@]}"; do
    os="${t%/*}"; arch="${t#*/}"
    ext=""
    [ "$os" = "windows" ] && ext=".exe"
    name="xenomorph-proxy-${os}-${arch}${ext}"
    echo "→ $name"
    # cgo нужен только darwin (systray → NSStatusItem); linux/windows — чистый Go
    cgo=0
    [ "$os" = "darwin" ] && cgo=1
    GOOS="$os" GOARCH="$arch" CGO_ENABLED="$cgo" go build -trimpath \
        -ldflags "-s -w -X proxyhub/internal/hub.version=$VERSION" \
        -o "$OUT/$name" ./cmd/hub
done

echo "Готово: $OUT/"
ls -lh "$OUT"
