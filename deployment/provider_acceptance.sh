#!/usr/bin/env bash
# Full disposable local acceptance, not external provider authorization.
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
bash deployment/prospective_acceptance.sh "$out"
mkdir "$out/provider"
python -m unittest discover -s tests -p 'test_provider_*.py' -v > "$out/provider/tests.log" 2>&1
for component in readiness adapter credentials expenditure response integration; do
  python -m "quantedge.provider_$component" > "$out/provider/$component-policy.json"
  python -m "quantedge.provider_$component" --qualification > "$out/provider/$component-qualification.json"
done
python -m quantedge.provider_acceptance > "$out/provider/consolidated.json"
python -m quantedge.provider_acceptance > "$out/provider/repeated.json"
cmp "$out/provider/consolidated.json" "$out/provider/repeated.json"
printf '%s\n' "$revision" > "$out/provider/revision.txt"
(cd "$out/provider"; sha256sum *.json *.log revision.txt > SHA256SUMS; sha256sum --check SHA256SUMS)
(cd "$out"; sha256sum --check PROSPECTIVE_SHA256SUMS; sha256sum --check INTELLIGENCE_SHA256SUMS; sha256sum --check SHA256SUMS)
for dir in prospective intelligence-functional intelligence-performance; do
  (cd "$out/$dir"; sha256sum --check SHA256SUMS)
done
test "$(git rev-parse HEAD)" = "$revision"
test -z "$(git status --porcelain)"
python - "$out" "$revision" <<'PY'
import hashlib,json,sys
from pathlib import Path
from quantedge.provider_acceptance import NAMES,reconcile
p=Path(sys.argv[1]); revision=sys.argv[2]
def load(name):
    return json.loads((p/name).read_text())
prior=load("prospective-acceptance.json")
r=load("provider/consolidated.json")
policies={n:load("provider/"+n+"-policy.json") for n in NAMES}
reports={n:load("provider/"+n+"-qualification.json") for n in NAMES}
if r!=reconcile(policies,reports,load("prospective/consolidated.json")):
    raise RuntimeError("retained component mismatch")
if (prior["source_revision"]!=revision or prior["status"]!="PASS_LOCAL_DESIGN_FIXTURES_ONLY"
        or r["status"]!="PASS_CONSOLIDATED_OFFLINE_PROVIDER_FIXTURES_ONLY"
        or (r["named_fixture_cases"],r["accepted_cases"],r["denied_cases"],r["uncertain_cases"])!=(219,82,132,5)):
    raise RuntimeError("acceptance mismatch")
for row in (prior,r):
    if any(row[k] is not False for k in ("research_admission","production_admission","release_authorized","holdout_release_authorized")) or any(row[k]!=0 for k in ("model_calls","actual_api_spend","economic_evaluations","real_orders","new_attempts_authorized")) or row["promotion"]!="BLOCKED":
        raise RuntimeError("authority mismatch")
files=("PROSPECTIVE_SHA256SUMS","provider/SHA256SUMS")
result={"classification":"LOCAL_OFFLINE_PROVIDER_FIXTURE_ACCEPTANCE_ONLY",
        "source_revision":revision,"status":"PASS_LOCAL_PROVIDER_FIXTURES_ONLY",
        "prospective_status":prior["status"],
        **{k:r[k] for k in ("named_fixture_cases","accepted_cases","denied_cases","uncertain_cases","race_trials","race_contenders","race_winners","race_denied")},
        "manifest_sha256":{f:hashlib.sha256((p/f).read_bytes()).hexdigest() for f in files},
        "model_calls":0,"actual_api_spend":0,"economic_evaluations":0,"real_orders":0,
        "provider_connected":False,"credential_loaded":False,
        "new_attempts_authorized":0,"holdout_release_authorized":False,"research_admission":False,
        "production_admission":False,"release_authorized":False,"promotion":"BLOCKED"}
with (p/"provider-acceptance.json").open("x") as f:
    json.dump(result,f,sort_keys=True);f.write("\n")
print(json.dumps(result,sort_keys=True))
PY
(cd "$out"; sha256sum PROSPECTIVE_SHA256SUMS provider/SHA256SUMS provider-acceptance.json > PROVIDER_SHA256SUMS; sha256sum --check PROVIDER_SHA256SUMS)
