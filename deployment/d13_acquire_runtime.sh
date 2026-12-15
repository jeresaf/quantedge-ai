#!/usr/bin/env bash
# Upstream package and source acquisition; no candidate changes or provider calls.
set -euo pipefail
umask 077
frozen="${1:?frozen comparative artifact}" out="${2:?new evidence directory}" scanners="${3:?verified scanners}"
mkdir "$out"
base=python@sha256:b47659d21a60135f52f162f9a9234784dcef99bdbaf6cd57c8486bfd0eddb29d
docker pull --platform linux/amd64 "$base"
docker image inspect "$base" > "$out/base-inspect.json"
docker buildx imagetools inspect --raw "$base" > "$out/base-registry-manifest.json"
if docker buildx imagetools inspect "$base" --format '{{json .Provenance}}' > "$out/base-provenance.json" 2> "$out/base-provenance.log"; then
  printf '%s\n' RETRIEVED_NOT_AUTHENTICATED > "$out/base-provenance-status.txt"
else
  printf '%s\n' UNAVAILABLE > "$out/base-provenance-status.txt"
fi
tmp="$(mktemp -d)"
cid=""
cleanup() {
  if [[ -n "$cid" ]]; then docker rm "$cid" >/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
cid="$(docker create --network none --platform linux/amd64 "$base")"
docker export "$cid" -o "$tmp/base-rootfs.tar"
docker rm "$cid" >/dev/null
cid=""
docker save "$base" -o "$tmp/base-image.tar"
"$scanners/syft" version > "$out/syft-version.txt"
"$scanners/syft" scan "docker-archive:$tmp/base-image.tar" -o syft-json > "$out/base-syft.json"
python -m deployment.d13_runtime_acquisition "$frozen" "$out" "$tmp/base-rootfs.tar"
image="$(docker image inspect "$base" --format '{{.Id}}')"
# Current signed package index observations, not a decision to upgrade.
bash deployment/probe_alpine_remediation.sh "$image" "$out"
for channel in main community; do
  if curl --fail --silent --show-error --location --retry 2 --max-time 60 --max-filesize 33554432 \
    "https://secdb.alpinelinux.org/v3.25/$channel.json" -o "$out/secdb-$channel.json"; then
    printf '%s\n' RETRIEVED > "$out/secdb-$channel-status.txt"
  else
    rm -f "$out/secdb-$channel.json"
    printf '%s\n' UNAVAILABLE > "$out/secdb-$channel-status.txt"
  fi
done
# Fetch exact retained package versions without installing. Verification uses the
# original base's APK trust store, not independently provisioned trust roots.
mkdir "$out/packages"
while IFS= read -r spec; do
  [[ "$spec" =~ ^[A-Za-z0-9_+.-]+=[A-Za-z0-9_+.:~-]+$ ]] || exit 1
  name="${spec%%=*}"
  version="${spec#*=}"
  file="$name-$version.apk"
  [[ "$name" != -* ]] || exit 1
  status=UNAVAILABLE_OR_UNVERIFIED
  if timeout 180 docker run --rm --user 0:0 --cap-drop ALL --security-opt no-new-privileges \
    --pids-limit 64 --memory 512m --cpus 1 -v "$(realpath "$out/packages"):/out" --entrypoint sh "$base" -ec '
      apk fetch --no-cache --output /out "$1"
      test -f "/out/$2"
      apk verify "/out/$2"
      chmod a+r "/out/$2"
    ' sh "$spec" "$file" > "$out/packages/$name.log" 2>&1; then
    status=VERIFIED_USING_BASE_APK_TRUST_STORE_ONLY
  fi
  printf '%s\t%s\n' "$spec" "$status" >> "$out/package-acquisition.tsv"
done < "$out/package-specs.txt"
# Keep acquisition evidence, not the exported base archives.
(cd "$out"; find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS; sha256sum --check SHA256SUMS)
