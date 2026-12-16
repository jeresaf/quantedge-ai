#!/usr/bin/env bash
# Full local software acceptance. Fresh detached checkout, disposable fixtures only.
# No exchange/provider credentials or real market data.
set -euo pipefail
umask 077
root="$(git rev-parse --show-toplevel)"
cd "$root"
test "$(uname -s)" = Linux
test "$(git rev-parse --is-shallow-repository)" = false
test -z "$(git status --porcelain --untracked-files=all)"
commit="$(git rev-parse HEAD)"
out="${1:?supply a fresh evidence directory outside the checkout}"
out="$(realpath -m "$out")"
case "$out/" in "$root/"*) echo "Evidence directory must be outside the checkout" >&2; exit 1;; esac
test ! -e "$out"
for exe in python git openssl age age-keygen sha256sum; do command -v "$exe" >/dev/null; done
test "$(age --version)" = v1.4.0
test "$(age-keygen --version)" = v1.4.0
python -c 'import sys; assert sys.version_info[:2] in ((3,12),(3,13)), "Use Python 3.12 or 3.13"'
if ! command -v chromedriver >/dev/null; then
    test -n "${CHROMEWEBDRIVER:-}" && test -x "$CHROMEWEBDRIVER/chromedriver"
fi
mkdir -m 700 "$out"
export PYTHONPATH="$root" PYTHONDONTWRITEBYTECODE=1
printf '%s\n' "$commit" > "$out/commit.txt"
{
    python --version
    openssl version
    age --version
    age-keygen --version
    if command -v chromedriver >/dev/null; then chromedriver --version; else "$CHROMEWEBDRIVER/chromedriver" --version; fi
} > "$out/tools.txt"
python -m quantedge.phase19_inventory --commit "$commit" --output "$out/inventory.json"
python deployment/check_sqlite_resources.py 2>&1 | tee "$out/full-suite.log"
# Do not accept skipped tests or a green shell pipe without the exact test result.
python - "$out/full-suite.log" <<'PY'
import pathlib,re,sys
s=pathlib.Path(sys.argv[1]).read_text()
assert len(re.findall(r"(?m)^Ran [1-9][0-9]* tests in ",s))==1
assert re.search(r"(?m)^OK$",s) and not re.search(r"(?m)^OK \(",s)
assert "SQLite unclosed connection warnings: 0" in s
PY
python -m quantedge > "$out/foundation.json"
python -m quantedge > "$out/foundation-repeated.json"
cmp "$out/foundation.json" "$out/foundation-repeated.json"
python -m quantedge.phase19_integration --output "$out/integration.json"
ipin="$(sha256sum "$out/inventory.json" | cut -d' ' -f1)"
rpin="$(sha256sum "$out/integration.json" | cut -d' ' -f1)"
python -m quantedge.phase19_security --commit "$commit" --inventory "$out/inventory.json" --inventory-pin "$ipin" --integration "$out/integration.json" --integration-pin "$rpin" --output "$out/security.json"
mkdir -m 700 "$out/browser"
python deployment/phase17_browser.py "$out/browser" | tee "$out/browser/browser.log"
python - "$out" <<'PY'
import hashlib,json,pathlib,re,sys
from quantedge.experiment_registry import canonical,digest
from quantedge.point_in_time_fixture import AUTHORITY
p=pathlib.Path(sys.argv[1])
i,r,s=[json.loads((p/n).read_bytes()) for n in ("inventory.json","integration.json","security.json")]
b=json.loads((p/"browser/browser.json").read_bytes())
for row in (i,r,s):
    assert all(type(row[k]) is type(v) and row[k]==v for k,v in AUTHORITY.items())
assert i["candidate_commit"]==s["candidate_commit"]==(p/"commit.txt").read_text().strip()
assert s["inventory_file_sha256"]==hashlib.sha256((p/"inventory.json").read_bytes()).hexdigest()
assert s["integration_file_sha256"]==hashlib.sha256((p/"integration.json").read_bytes()).hexdigest()
assert len(s["external_gates"])==9 and all(x["status"]=="BLOCKED" for x in s["external_gates"])
assert b["browser_routes"]==18 and b["passed"]==14 and b["denied"]==4 and b["production_admission"] is False
n=int(re.search(r"(?m)^Ran (\d+) tests in ",(p/"full-suite.log").read_text())[1])
body={"classification":"PHASE19_SOFTWARE_ACCEPTANCE_ONLY","status":"PASS_SOFTWARE_ACCEPTANCE_ADMISSION_BLOCKED",
      "candidate_commit":i["candidate_commit"],"tests":n,"skipped":0,"sqlite_resource_warnings":0,
      "browser_checks":18,"http_checks":len(r["http_checks"]),"external_gates_blocked":9,
      "execution_location_attested":False,"container_qualification":"SEPARATE_EXACT_COMMIT_HOSTED_EVIDENCE",
      "inventory_sha256":i["sha256"],"integration_sha256":r["sha256"],"security_sha256":s["sha256"],**AUTHORITY}
(p/"acceptance.json").write_text(canonical(dict(body,sha256=digest(body)))+"\n")
PY
test "$(git rev-parse HEAD)" = "$commit"
test -z "$(git status --porcelain --untracked-files=all)"
(
  cd "$out"
  find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
  sha256sum --check SHA256SUMS
)
cat "$out/acceptance.json"
