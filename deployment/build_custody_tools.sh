#!/usr/bin/env bash
# Disposable hosted candidate build. Not an operator key-generation command.
set -euo pipefail
dest="${1:?fresh destination required}"
mkdir "$dest"
dest="$(realpath "$dest")"
export GOTOOLCHAIN=local GOSUMDB=sum.golang.org GOPROXY=https://proxy.golang.org CGO_ENABLED=0 GOBIN="$dest"
test "$(go env GOVERSION)" = go1.27.5
go install filippo.io/age/cmd/age@v1.4.0
go install filippo.io/age/cmd/age-keygen@v1.4.0
for name in age age-keygen; do
  test -x "$dest/$name"
  go version -m "$dest/$name"
  go version -m "$dest/$name" | awk '$1=="mod" && $2=="filippo.io/age" && $3=="v1.4.0"{found=1} END{exit !found}'
done
test "$("$dest/age" --version)" = v1.4.0
sha256sum "$dest/age" "$dest/age-keygen"
