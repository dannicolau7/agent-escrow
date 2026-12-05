#!/bin/sh
# Build the signer for every platform we publish, with checksums.
#   ./build-all.sh OUTPUT_DIRECTORY
set -eu
out="$1"
mkdir -p "$out"
build() {
  GOOS="$1" GOARCH="$2" CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$out/escrow-signer-$1-$2$3" .
}
build linux amd64 ""
build linux arm64 ""
build darwin amd64 ""
build darwin arm64 ""
build windows amd64 ".exe"
cd "$out"
sha256sum escrow-signer-* > SHA256SUMS
