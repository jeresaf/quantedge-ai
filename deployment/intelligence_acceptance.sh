#!/usr/bin/env bash
# Explicit disposable operator acceptance; no production credentials or admission.
set -euo pipefail
umask 077
cd "$(git rev-parse --show-toplevel)"
test -z "$(git status --porcelain)" || { echo "Clean checkout required" >&2; exit 1; }
out="${1:?Provide an unused absolute evidence directory outside the checkout}"
[[ "$out" == /* ]] || exit 1
out="$(realpath -m "$out")"
case "$out/" in "$PWD/"*) echo "Evidence must be outside the checkout" >&2; exit 1;; esac
revision="$(git rev-parse HEAD)"
unset PYTHONOPTIMIZE
bash deployment/local_acceptance.sh "$out"
python -m quantedge.intelligence_qualification "$out/intelligence-functional" --revision "$revision"
python -m quantedge.intelligence_performance "$out/intelligence-performance" --revision "$revision"
(cd "$out"; sha256sum --check SHA256SUMS)
for directory in intelligence-functional intelligence-performance; do
  (cd "$out/$directory"; sha256sum --check SHA256SUMS)
done
test "$(git rev-parse HEAD)" = "$revision"
test -z "$(git status --porcelain)" || { echo "Checkout changed during acceptance" >&2; exit 1; }
python - "$out" "$revision" <<'PY'
import json,sys,hashlib
from pathlib import Path
out=Path(sys.argv[1])
revision=sys.argv[2]
foundation=json.loads((out/"result.json").read_text())
functional=json.loads((out/"intelligence-functional/qualification.json").read_text())
performance=json.loads((out/"intelligence-performance/performance.json").read_text())
def require(condition,message):
    if not condition:
        raise RuntimeError(message)
require(foundation["status"]=="PASS" and foundation["production_admission"] is False
        and foundation["release_authorized"] is False and foundation["real_orders"]==0,"foundation acceptance mismatch")
require((out/"environment.txt").read_text().splitlines()[0]==revision,"foundation revision mismatch")
require(functional["status"]=="PASS" and functional["case_count"]==16
        and functional["independent_route_pairs"]==4,"functional qualification mismatch")
require(performance["status"]=="PASS_CORRECTNESS_BASELINE_ONLY"
        and performance["successful_transitions"]==44 and performance["race_trials"] and len(performance["race_trials"])==4
        and performance["race_winners"]==4 and performance["race_denied"]==12
        and performance["performance_thresholds_enforced"] is False,"performance correctness mismatch")
for report in (functional,performance):
    require(report["source_revision"]==revision,"intelligence revision mismatch")
    require(report["production_admission"] is False and report["research_admission"] is False
            and report["real_orders"]==0 and report["actual_api_spend"]==0
            and report["economic_evaluations"]==0 and report["promotion"]=="BLOCKED","authority mismatch")
require(functional["external_model_calls"]==0 and performance["model_calls"]==0,"external model activity")
files=("SHA256SUMS","intelligence-functional/SHA256SUMS","intelligence-performance/SHA256SUMS")
summary={"classification":"LOCAL_SYNTHETIC_INTELLIGENCE_ACCEPTANCE_ONLY","source_revision":revision,
         "status":"PASS_LOCAL_FIXTURE_ACCEPTANCE_ONLY","foundation_status":foundation["status"],
         "functional_cases":functional["case_count"],"performance_transitions":performance["successful_transitions"],
         "race_winners":performance["race_winners"],"race_denied":performance["race_denied"],
         "performance_thresholds_enforced":False,
         "manifest_sha256":{name:hashlib.sha256((out/name).read_bytes()).hexdigest() for name in files},
         "model_calls":0,"actual_api_spend":0,"economic_evaluations":0,"real_orders":0,
         "research_admission":False,"production_admission":False,"release_authorized":False,"promotion":"BLOCKED"}
(out/"intelligence-acceptance.json").write_text(json.dumps(summary,sort_keys=True,separators=(",",":"))+"\n")
print(json.dumps(summary,sort_keys=True))
PY
(cd "$out"; sha256sum SHA256SUMS intelligence-functional/SHA256SUMS intelligence-performance/SHA256SUMS intelligence-acceptance.json > INTELLIGENCE_SHA256SUMS; sha256sum --check INTELLIGENCE_SHA256SUMS)
