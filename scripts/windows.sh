#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build dist
out=$(mktemp -d "$PWD/build/windows.XXXXXX")
: "${WINTUN_ZIP:=$PWD/build/wintun.zip}"
if [[ ! -f $WINTUN_ZIP ]]; then
  curl -fsSL https://www.wintun.net/builds/wintun-0.14.1.zip -o "$WINTUN_ZIP"
fi
echo "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51  $WINTUN_ZIP" | sha256sum -c
unzip -p "$WINTUN_ZIP" wintun/bin/amd64/wintun.dll > "$out/wintun.dll"
unzip -p "$WINTUN_ZIP" wintun/LICENSE.txt > "$out/Wintun-LICENSE.txt"
cp ui/OFL.txt "$out/"
if [[ -f NOTICE.txt ]]; then cp NOTICE.txt "$out/"; fi
go run github.com/tc-hib/go-winres@v0.3.3 simply --arch amd64 --manifest gui --admin \
  --file-version 0.1.0.4 --product-version 0.1.0.4 --product-name 'Пиратская бухта' \
  --file-description 'Пиратская бухта' --icon ui/icon.png --out cmd/windows/rsrc
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -H windowsgui" \
  -o "$out/PirateBay.exe" ./cmd/windows
(cd "$out"; zip -q "$out/PirateBay-Windows-x64.zip" PirateBay.exe wintun.dll *.txt)
mv "$out/PirateBay-Windows-x64.zip" dist/
