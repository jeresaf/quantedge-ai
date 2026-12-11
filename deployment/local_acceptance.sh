#!/usr/bin/env bash
# Explicit operator invocation only, disposable fixture state, no production credentials.
set -euo pipefail
umask 077
cd "$(git rev-parse --show-toplevel)"
test -z "$(git status --porcelain)" || { echo "Clean checkout required" >&2; exit 1; }
out="${1:?Provide an unused absolute evidence directory outside the checkout}"
[[ "$out" == /* ]] || exit 1
out="$(realpath -m "$out")"
case "$out/" in "$PWD/"*) echo "Evidence must be outside the checkout" >&2; exit 1;; esac
mkdir -m 700 "$out"
export PYTHONPATH="$PWD:$PWD/tests"
unset PYTHONOPTIMIZE
python - <<'PY'
import sys,importlib.metadata as m
assert sys.version_info[:2] in ((3,12),(3,13))
for n,v in {"websockets":"16.0","duckdb":"1.4.5","pytz":"2025.2"}.items():
    assert m.version(n)==v,(n,m.version(n))
PY
test "$(age --version)" = v1.4.0
for tool in age age-keygen; do
  binary="$(command -v "$tool")"
  go version -m "$binary" > "$out/$tool-build.txt"
  grep -Eq 'go1\.27\.5$' "$out/$tool-build.txt"
  awk '($1=="mod" || $1=="dep") && $2=="filippo.io/age" && $3=="v1.4.0"{ok=1} END{exit !ok}' "$out/$tool-build.txt"
  awk '$1=="dep" && $2=="golang.org/x/crypto" && $3=="v0.59.0"{ok=1} END{exit !ok}' "$out/$tool-build.txt"
done
{
  git rev-parse HEAD
  uname -a
  python --version
  openssl version
  docker version
  docker compose version
  sha256sum "$(command -v age)" "$(command -v age-keygen)"
} > "$out/environment.txt"
python -m unittest discover -s tests -v 2>&1 | tee "$out/foundation.log"
python -m unittest discover -s tests_optional -v 2>&1 | tee "$out/optional.log"
python -m quantedge > "$out/first.json"
python -m quantedge > "$out/second.json"
cmp "$out/first.json" "$out/second.json"
python deployment/operational_workload.py | tee "$out/workload.json"
python deployment/interruption_rehearsal.py --real-clock | tee "$out/interruption.json"
python deployment/portable_recovery.py export "$out/transfer" | tee "$out/transfer.json"
read -r research archive < <(python - "$out/transfer.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
print(r["research_manifest_sha256"],r["archive_manifest_sha256"])
PY
)
python deployment/portable_recovery.py recover "$out/transfer" "$out/restored" --research "$research" --archive "$archive" | tee "$out/recovery.json"
# Dedicated restricted container fixture. No operational mounts.
state="$(mktemp -d)"
export COMPOSE_PROJECT_NAME="quantedge-acceptance-$(basename "$state" | tr -cd "a-zA-Z0-9" | tr "[:upper:]" "[:lower:]")"
chmod 755 "$state"
trap 'docker compose -f deployment/compose.yaml down >/dev/null 2>&1 || true; sudo chown -R "$(id -u):$(id -g)" "$state"; rm -rf "$state"' EXIT
export QUANTEDGE_STATE_DIR="$state/ledger"
export QUANTEDGE_POLICY_FILE="$state/policy.json"
mkdir -m 700 "$QUANTEDGE_STATE_DIR"
python deployment/signed_smoke.py prepare "$QUANTEDGE_STATE_DIR" "$QUANTEDGE_POLICY_FILE"
chmod 444 "$QUANTEDGE_POLICY_FILE"
sudo chown -R 10001:10001 "$QUANTEDGE_STATE_DIR"
docker compose -f deployment/compose.yaml build
docker compose -f deployment/compose.yaml run --rm -T --entrypoint python research -c 'import os; assert os.getuid()==10001; assert not os.access("/app",os.W_OK); assert not os.access("/policy.json",os.W_OK); assert set(os.listdir("/sys/class/net"))=={"lo"}; s=open("/proc/self/status").read(); assert "NoNewPrivs:\t1" in s and "CapEff:\t0000000000000000" in s'
for kind in first restart; do
  docker compose -f deployment/compose.yaml run --rm -T research --root /state --policy /policy.json --cycles 1 | tee "$out/container-$kind.json"
done
python - "$out" <<'PY'
import json,sys
from pathlib import Path
p=Path(sys.argv[1])
for name,expected in (("first",{"COMPLETE":1}),("restart",{"IDLE":1})):
    r=json.loads((p/f"container-{name}.json").read_text())
    assert r["outcomes"]==expected and r["real_orders"]==0 and r["production_admission"] is False
PY
sudo chown -R "$(id -u):$(id -g)" "$QUANTEDGE_STATE_DIR"
python deployment/recovery_rehearsal.py "$QUANTEDGE_STATE_DIR" "$QUANTEDGE_POLICY_FILE" | tee "$out/encrypted-recovery.json"
printf '%s\n' '{"classification":"LOCAL_DISPOSABLE_ACCEPTANCE_ONLY","status":"PASS","production_admission":false,"release_authorized":false,"real_orders":0}' > "$out/result.json"
(cd "$out"; sha256sum ./*.json ./*.txt ./*.log > SHA256SUMS; sha256sum --check SHA256SUMS)
