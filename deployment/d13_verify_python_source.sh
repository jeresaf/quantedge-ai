#!/usr/bin/env bash
# Source acquisition only. Never execute downloaded source.
set -euo pipefail
umask 077
out="${1:?unused output directory}"
mkdir "$out"
key=7169605F62C751356D054A26A821E680E5FA6305
base=https://www.python.org/ftp/python/3.13.18
fetch() { curl --fail --silent --show-error --location --retry 2 --max-time 180 --max-filesize "$1" "$2" -o "$3"; }
fetch 67108864 "$base/Python-3.13.18.tar.xz" "$out/Python-3.13.18.tar.xz"
fetch 1048576 "$base/Python-3.13.18.tar.xz.asc" "$out/Python-3.13.18.tar.xz.asc"
fetch 1048576 "https://keys.openpgp.org/vks/v1/by-fingerprint/$key" "$out/release-key.asc"
(cd "$out"; echo 'abb0102e6d4ae027509bcb82327d9dd85515b44a3ba8ad538cfc5e9847029f68  Python-3.13.18.tar.xz' | sha256sum --check)
export GNUPGHOME="$(mktemp -d)"
trap 'gpgconf --kill all || true; rm -rf "$GNUPGHOME"' EXIT
gpg --batch --import "$out/release-key.asc" > "$out/gpg-import.log" 2>&1
gpg --batch --with-colons --fingerprint > "$out/key-fingerprints.txt"
# No other primary key admitted.
python - "$out/key-fingerprints.txt" "$key" <<'PY'
import sys
from pathlib import Path
primary=[]
pending=False
for line in Path(sys.argv[1]).read_text().splitlines():
    fields=line.split(":")
    if fields[0]=="pub": pending=True
    elif fields[0]=="fpr" and pending:
        primary.append(fields[9]); pending=False
if primary!=[sys.argv[2]]: raise SystemExit("unexpected primary key")
PY
gpg --batch --no-auto-key-retrieve --status-fd 1 --verify "$out/Python-3.13.18.tar.xz.asc" \
  "$out/Python-3.13.18.tar.xz" > "$out/gpg-status.txt" 2> "$out/gpg-verify.log"
cat "$out/gpg-status.txt"
