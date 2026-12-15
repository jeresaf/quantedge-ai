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
# Acquire exact APK bytes using refreshed indexes and package names. A newer
# version is not accepted in place of the frozen package. Stream verified
# archives out of a disposable container; do not bind a writable host directory.
mkdir "$out/packages"
while IFS= read -r spec; do
  [[ "$spec" =~ ^[A-Za-z0-9_+.-]+=[A-Za-z0-9_+.:~-]+$ ]] || exit 1
  name="${spec%%=*}"
  version="${spec#*=}"
  file="$name-$version.apk"
  [[ "$name" != -* ]] || exit 1
  status=UNAVAILABLE_OR_UNVERIFIED
  if timeout 180 docker run --rm --user 0:0 --cap-drop ALL --security-opt no-new-privileges \
    --pids-limit 64 --memory 512m --cpus 1 --entrypoint sh "$base" -ec '
      tmp="$(mktemp -d)"
      apk update >&2
      apk fetch --output "$tmp" "$1" >&2
      test -f "$tmp/$2"
      apk verify "$tmp/$2" >&2
      cat "$tmp/$2"
    ' sh "$name" "$file" > "$out/packages/$file.partial" 2> "$out/packages/$name.log" &&
    [[ -s "$out/packages/$file.partial" ]]; then
    mv "$out/packages/$file.partial" "$out/packages/$file"
    status=VERIFIED_USING_BASE_APK_TRUST_STORE_ONLY
    # Reverify offline, extract without installing or executing package code.
    if timeout 120 docker run --rm -i --network none --user 0:0 --cap-drop ALL \
      --security-opt no-new-privileges --pids-limit 64 --memory 512m --cpus 1 \
      --entrypoint sh "$base" -ec '
        tmp="$(mktemp -d)"
        cat > "$tmp/package.apk"
        apk verify "$tmp/package.apk" >&2
        mkdir "$tmp/payload"
        apk extract --no-chown --destination "$tmp/payload" "$tmp/package.apk" >&2
        python -c "
import hashlib,json,sys
from pathlib import Path
root=Path(sys.argv[1])
rows={}
for p in root.rglob(\"*\"):
    if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(root): continue
    with p.open(\"rb\") as f:
        if f.read(4)!=b\"\\x7fELF\": continue
        f.seek(0)
        rows[\"/\"+str(p.relative_to(root))]=hashlib.file_digest(f,\"sha256\").hexdigest()
print(json.dumps(rows,sort_keys=True))
" "$tmp/payload"
      ' < "$out/packages/$file" > "$out/packages/$file.elf.json.partial" 2> "$out/packages/$name.extract.log"; then
      mv "$out/packages/$file.elf.json.partial" "$out/packages/$file.elf.json"
    else
      rm -f "$out/packages/$file.elf.json.partial"
    fi
  else
    rm -f "$out/packages/$file.partial"
  fi
  printf '%s\t%s\n' "$spec" "$status" >> "$out/package-acquisition.tsv"
done < "$out/package-specs.txt"
cat "$out/package-acquisition.tsv"
# Acquire source recipe named in the retrieved amd64 provenance. Source hash
# agreement is not signed build attestation or independent release approval.
recipe_commit=fe8f639a49fc86ff2976eabe836322d4c6ccc360
if curl --fail --silent --show-error --location --retry 2 --max-time 60 --max-filesize 1048576 \
  "https://raw.githubusercontent.com/docker-library/python/$recipe_commit/3.13/alpine3.25/Dockerfile" \
  -o "$out/upstream-python.Dockerfile"; then
  printf '%s\n' RETRIEVED > "$out/upstream-recipe-status.txt"
else
  rm -f "$out/upstream-python.Dockerfile"
  printf '%s\n' UNAVAILABLE > "$out/upstream-recipe-status.txt"
fi
python -m deployment.d13_package_payload_review "$out"
# Keep acquisition evidence, not the exported base archives.
(cd "$out"; find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS; sha256sum --check SHA256SUMS)
