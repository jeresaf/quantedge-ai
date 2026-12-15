#!/usr/bin/env bash
# Full local disposable acceptance, on one exact clean revision.
set -euo pipefail
umask 077
cd "$(git rev-parse --show-toplevel)"
test -z "$(git status --porcelain)" || { echo "Clean checkout required" >&2; exit 1; }
out="${1:?Provide an unused absolute evidence directory outside checkout}"
[[ "$out" == /* ]] || exit 1
out="$(realpath -m "$out")"
case "$out/" in "$PWD/"*) echo "Evidence must be outside checkout" >&2; exit 1;; esac
revision="$(git rev-parse HEAD)"
unset PYTHONOPTIMIZE
bash deployment/intelligence_acceptance.sh "$out"
mkdir "$out/prospective"
python -m unittest discover -s tests -p 'test_prospective_*.py' -v > "$out/prospective/tests.log" 2>&1
for component in design provider data risk execution; do
  python -m "quantedge.prospective_$component" > "$out/prospective/$component-contract.json"
  python -m "quantedge.prospective_$component" --qualification > "$out/prospective/$component-qualification.json"
done
python -m quantedge.prospective_acceptance > "$out/prospective/consolidated.json"
python -m quantedge.prospective_acceptance > "$out/prospective/repeated.json"
cmp "$out/prospective/consolidated.json" "$out/prospective/repeated.json"
printf '%s\n' "$revision" > "$out/prospective/revision.txt"
(cd "$out/prospective"; sha256sum *.json *.log revision.txt > SHA256SUMS; sha256sum --check SHA256SUMS)
(cd "$out"; sha256sum --check INTELLIGENCE_SHA256SUMS)
test "$(git rev-parse HEAD)" = "$revision"
test -z "$(git status --porcelain)"
python - "$out" "$revision" <<'PY'
import hashlib,json,sys
from pathlib import Path
p=Path(sys.argv[1]); revision=sys.argv[2]
i=json.loads((p/"intelligence-acceptance.json").read_text())
r=json.loads((p/"prospective/consolidated.json").read_text())
if (i["source_revision"]!=revision or i["status"]!="PASS_LOCAL_FIXTURE_ACCEPTANCE_ONLY"
        or r["status"]!="PASS_CONSOLIDATED_DESIGN_FIXTURES_ONLY"
        or (r["fixture_cases"],r["accepted_cases"],r["blocked_cases"])!=(60,16,44)):
    raise RuntimeError("acceptance mismatch")
for row in (i,r):
    if any(row[k] is not False for k in ("research_admission","production_admission","release_authorized")) or any(row[k]!=0 for k in ("model_calls","actual_api_spend","economic_evaluations","real_orders")) or row["promotion"]!="BLOCKED":
        raise RuntimeError("authority mismatch")
files=("INTELLIGENCE_SHA256SUMS","prospective/SHA256SUMS")
result={"classification":"LOCAL_PROSPECTIVE_FIXTURE_ACCEPTANCE_ONLY",
        "source_revision":revision,"status":"PASS_LOCAL_DESIGN_FIXTURES_ONLY",
        "intelligence_status":i["status"],"fixture_cases":60,"accepted_cases":16,"blocked_cases":44,
        "manifest_sha256":{f:hashlib.sha256((p/f).read_bytes()).hexdigest() for f in files},
        "model_calls":0,"actual_api_spend":0,"economic_evaluations":0,"real_orders":0,
        "new_attempts_authorized":0,"holdout_release_authorized":False,"research_admission":False,
        "production_admission":False,"release_authorized":False,"promotion":"BLOCKED"}
with (p/"prospective-acceptance.json").open("x") as f:
    json.dump(result,f,sort_keys=True);f.write("\n")
print(json.dumps(result,sort_keys=True))
PY
(cd "$out"; sha256sum INTELLIGENCE_SHA256SUMS prospective/SHA256SUMS prospective-acceptance.json > PROSPECTIVE_SHA256SUMS; sha256sum --check PROSPECTIVE_SHA256SUMS)
