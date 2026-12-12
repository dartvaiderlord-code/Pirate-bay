#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
{
  echo 'Go standard library'
  cat "$(go env GOROOT)/LICENSE"
  for platform in android windows; do
    GOOS="$platform" GOARCH=amd64 CGO_ENABLED=1 go list -deps \
      -f '{{if .Module}}{{if not .Module.Main}}{{.Module.Path}} {{.Module.Version}} {{.Module.Dir}}{{end}}{{end}}' "./cmd/$platform"
  done | sort -u | while read -r name version dir; do
    [[ -n "$dir" ]] || continue
    printf '\n%s %s\n\n' "$name" "$version"
    for file in LICENSE LICENSE.md COPYING; do
      if [[ -f "$dir/$file" ]]; then cat "$dir/$file"; break; fi
    done
    if [[ -f "$dir/webviewloader/sdk/LICENSE.txt" ]]; then
      printf '\nMicrosoft WebView2 Loader\n'
      cat "$dir/webviewloader/sdk/LICENSE.txt"
    fi
  done
} | sed -e 's/[[:space:]]*$//' > NOTICE.txt
