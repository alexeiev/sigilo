#!/bin/sh
set -eu

output=${1:?pass an output directory}
version=${SIGILO_VERSION:-dev}
mkdir -p "$output"
for target in linux/amd64 linux/arm64 darwin/arm64; do
  CGO_ENABLED=0 GOOS=${target%/*} GOARCH=${target#*/} go build -mod=readonly -trimpath -buildvcs=false \
    -ldflags "-s -w -X main.version=$version" \
    -o "$output/sigiloctl-${target%/*}-${target#*/}" ./backend/cmd/sigiloctl
done

(
  cd "$output"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum sigiloctl-darwin-arm64 sigiloctl-linux-amd64 sigiloctl-linux-arm64
  else
    shasum -a 256 sigiloctl-darwin-arm64 sigiloctl-linux-amd64 sigiloctl-linux-arm64
  fi
) > "$output/sigiloctl-sha256.txt"
