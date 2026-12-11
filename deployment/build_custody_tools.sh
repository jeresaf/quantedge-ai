#!/usr/bin/env bash
# Disposable hosted candidate build. Not an operator key-generation command.
set -euo pipefail
dest="${1:?fresh destination required}"
mkdir "$dest"
dest="$(realpath "$dest")"
export GOTOOLCHAIN=local GOSUMDB=sum.golang.org GOPROXY=https://proxy.golang.org CGO_ENABLED=0
export GOPRIVATE= GONOSUMDB= GONOPROXY= GOFLAGS= GOWORK=off
test "$(go env GOVERSION)" = go1.27.5
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
go mod init quantedge.invalid/custody-build
# go install pkg@version ignores the calling module's dependency constraints.
# Build the upstream command packages in this separate, explicitly constrained module.
go get filippo.io/age/cmd/age@v1.4.0 filippo.io/age/cmd/age-keygen@v1.4.0 golang.org/x/crypto@v0.59.0
go mod verify
cp go.mod "$dest/build.go.mod"
cp go.sum "$dest/build.go.sum"
go list -m all > "$dest/build-modules.txt"
for name in age age-keygen; do
  go build -mod=readonly -trimpath -ldflags="-X main.Version=v1.4.0" -o "$dest/$name" "filippo.io/age/cmd/$name"
  test -x "$dest/$name"
  go version -m "$dest/$name" | tee "$dest/$name-build.txt"
  awk '$1=="path" && $2=="filippo.io/age/cmd/'"$name"'"{found=1} END{exit !found}' "$dest/$name-build.txt"
  awk '($1=="mod" || $1=="dep") && $2=="filippo.io/age" && $3=="v1.4.0"{found=1} END{exit !found}' "$dest/$name-build.txt"
  awk '$1=="dep" && $2=="golang.org/x/crypto" && $3=="v0.59.0"{found=1} END{exit !found}' "$dest/$name-build.txt"
  if grep -Eq '^[[:space:]]*=>' "$dest/$name-build.txt"; then
    echo "Unexpected module replacement" >&2
    exit 1
  fi
done
test "$("$dest/age" --version)" = v1.4.0
test "$("$dest/age-keygen" --version)" = v1.4.0
sha256sum "$dest/age" "$dest/age-keygen"
