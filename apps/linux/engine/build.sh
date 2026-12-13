#!/usr/bin/env bash
# Go 1.24.6, no cgo. With the published vendor archive this works offline.
set -euo pipefail
cd "$(dirname "$0")"
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -buildvcs=false \
    -tags with_clash_api,with_quic,with_wireguard,with_utls \
    -ldflags '-s -w' -o "iwan-engine-$arch" .
done
