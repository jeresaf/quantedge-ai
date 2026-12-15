"""Consolidated R7–R10 engineering acceptance over the original R5 evidence.
Never authorizes credentials, spending, research, orders or promotion.
"""
import argparse
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import unittest

from .r7_advisory_scope_review import Evidence, PINNED, REVISION, ALPINE, SCRATCH, digest, require, review as advisory_review
from .r8_native_provenance_review import review as native_review

HOST_REPORT = "bd44b6e324350246c4750588e35b3cfa738af8908d011cfc0a84c6ca0aec73e3"
LOCAL_PINS = {"PROSPECTIVE_SHA256SUMS":"103c4d8e7eddc938904e7c075af39fd6873023f139fb67a3109221ce14143210",
              "provider/SHA256SUMS":"505b762479b40654d07b7e083869caaa1953e08d55e300aa92e5a144e43e3d13"}
MONEY_SHA = "7c2d616423628b4b75d0b538be441ff16da9afca3b661160923b5e03241c9ae7"
PATTERNS = ("test_r7_advisory_scope_review.py","test_r8_native_provenance_review.py",
            "test_r9_recovery_witness.py","test_r10_consolidated_review.py")
BLOCKERS = (
    "INDEPENDENT_RUNTIME_ADVISORY_DISPOSITIONS",
    "AUTHENTICATED_NATIVE_BUILD_PROVENANCE",
    "INDEPENDENT_SCANNER_COVERAGE",
    "INDEPENDENT_PHYSICAL_HOST_RECOVERY_AND_KEY_CUSTODY",
    "HISTORICAL_ATTEMPT_AND_HOLDOUT_CUSTODY",
    "APPROVED_PROTOCOL_REFERENCES_AND_RESEARCH_AUTHORITY",
    "AUTHENTICATED_CREDENTIAL_AND_TRANSPORT_ARCHITECTURE",
    "APPROVED_PROVIDER_MODEL_PRICE_AND_GLOBAL_BILLING",
    "INDEPENDENT_ADMISSION_AND_RELEASE_AUTHORITY",
)

def manifest_entries(raw):
    rows={}
    for line in raw.decode("utf-8").splitlines():
        m=re.fullmatch(r"([0-9a-f]{64}) [ *]([^\r\n]+)",line)
        require(m is not None,"invalid manifest entry")
        h,name=m.groups()
        if name.startswith("./"):
            name=name[2:]
        p=PurePosixPath(name)
        require(name not in rows and name not in ("",".") and not p.is_absolute()
                and str(p)==name and ".." not in p.parts and "\\" not in name,
                "unsafe or duplicate manifest path")
        rows[name]=h
    require(bool(rows),"empty manifest")
    return rows

def read_manifest(e,name,expected=None,required=None):
    p=e.root/name
    require(p.resolve(strict=True)==p and p.is_file() and p.stat().st_size<=1024*1024,
            "unsafe manifest")
    raw=p.read_bytes()
    h=digest(raw)
    if expected is not None:
        require(h==expected,"manifest pin mismatch: "+name)
    e.read(name,h)
    rows=manifest_entries(raw)
    if required is not None:
        require(set(rows)==set(required),"manifest inventory mismatch: "+name)
    prefix=str(PurePosixPath(name).parent)
    files={(n if prefix=="." else prefix+"/"+n):e.read(n if prefix=="." else prefix+"/"+n,v)
           for n,v in rows.items()}
    return files

def zero_authority(row,holdout=False):
    require(all(row.get(k) is False for k in ("provider_connected","credential_loaded",
            "research_admission","production_admission","release_authorized"))
            and all(type(row.get(k)) is int and row[k]==0 for k in
                    ("actual_api_spend","model_calls","economic_evaluations","real_orders"))
            and row.get("promotion")=="BLOCKED","unexpected external authority")
    if holdout:
        require(row.get("holdout_release_authorized") is False
                and type(row.get("new_attempts_authorized")) is int
                and row["new_attempts_authorized"]==0,"unexpected research authority")

def provider_counts(row):
    require(tuple(row[k] for k in ("named_fixture_cases","accepted_cases","denied_cases","uncertain_cases",
             "race_trials","race_contenders","race_winners","race_denied"))==(219,82,132,5,4,16,8,8),
            "provider coverage mismatch")

def money_check(row):
    zero_authority(row)
    require(row["status"]=="PASS_OFFLINE_MONETARY_FIXTURES_ONLY"
            and row["classification"]=="MONETARY_FIXTURE_QUALIFICATION_ONLY"
            and row["sha256"]==MONEY_SHA and len(row["cases"])==13
            and len({r["case"] for r in row["cases"]})==13
            and row["race"]=={"contenders":4,"winners":2,"denied":2},
            "monetary coverage mismatch")
    from collections import Counter
    require(Counter(r["status"] for r in row["cases"])=={
            "DENIED_NO_MUTATION":10,"RECONCILED_FIXTURE":1,"UNCERTAIN":1,"DISCREPANCY":1},
            "monetary outcome mismatch")

def hosted_review(root):
    e=Evidence(root)
    summary=e.json("qualification-summary.json",PINNED["qualification-summary.json"])
    register=e.json("open-runtime-review.json",PINNED["open-runtime-review.json"])
    p=e.root/"provider-runtime/result.json"
    require(p.resolve(strict=True)==p and p.is_file() and p.stat().st_size<=65536,
            "unsafe hosted provider result")
    raw=p.read_bytes()
    row=json.loads(e.read("provider-runtime/result.json",digest(raw)))
    zero_authority(row)
    require(row["holdout_release_authorized"] is False and row["security_gate"]=="BLOCKED"
            and row["classification"]=="COMBINED_EXACT_IMAGE_OFFLINE_PROVIDER_FIXTURES_ONLY"
            and row["status"]=="PASS_OFFLINE_IMAGE_FIXTURES_ONLY" and row["report_bytes_equal"] is True
            and row["provider_cases"]==219 and row["monetary_cases"]==13
            and row["source_commit"]==summary["source_commit"]==register["source_commit"]==REVISION
            and row["alpine_image_id"]==summary["alpine_image_id"]==ALPINE
            and row["scratch_image_id"]==summary["scratch_image_id"]==SCRATCH,
            "hosted exact-image result mismatch")
    links=row["evidence_sha256"]
    require(set(links)=={"qualification-summary.json","open-runtime-review.json","provider-runtime/images.txt",
                        "provider-runtime/host.json","provider-runtime/alpine.json","provider-runtime/scratch.json"},
            "hosted link inventory mismatch")
    require(all(links[n]==h for n,h in PINNED.items())
            and all(links["provider-runtime/"+n+".json"]==HOST_REPORT for n in ("host","alpine","scratch")),
            "hosted report pin mismatch")
    files=e.links(row)
    require(files["provider-runtime/images.txt"].decode().splitlines()==[ALPINE,SCRATCH],
            "image list mismatch")
    require(files["provider-runtime/host.json"]==files["provider-runtime/alpine.json"]==
            files["provider-runtime/scratch.json"],"exact-image bytes differ")
    report=json.loads(files["provider-runtime/host.json"])
    require(set(report)=={"provider","monetary"},"hosted component inventory mismatch")
    provider=report["provider"]
    zero_authority(provider,True)
    provider_counts(provider)
    require(provider["status"]=="PASS_CONSOLIDATED_OFFLINE_PROVIDER_FIXTURES_ONLY"
            and len(provider["missing_protocol_references"])==12,"provider report mismatch")
    money_check(report["monetary"])
    read_manifest(e,"provider-runtime/SHA256SUMS",required=(
        "alpine.json","host.json","scratch.json","result.json","images.txt"))
    return report,dict(sorted(e.checked.items()))

def local_review(root,host):
    e=Evidence(root)
    outer=read_manifest(e,"PROVIDER_SHA256SUMS",required=(
        "PROSPECTIVE_SHA256SUMS","provider/SHA256SUMS","provider-acceptance.json"))
    for name,h in LOCAL_PINS.items():
        require(digest(outer[name])==h,"local transcript pin mismatch: "+name)
    local=json.loads(outer["provider-acceptance.json"])
    zero_authority(local,True)
    provider_counts(local)
    require(local["status"]=="PASS_LOCAL_PROVIDER_FIXTURES_ONLY"
            and local["source_revision"]==REVISION and local["manifest_sha256"]==LOCAL_PINS,
            "local provider scope mismatch")
    prospective=read_manifest(e,"PROSPECTIVE_SHA256SUMS",LOCAL_PINS["PROSPECTIVE_SHA256SUMS"],
                    ("INTELLIGENCE_SHA256SUMS","prospective/SHA256SUMS","prospective-acceptance.json"))
    intelligence=read_manifest(e,"INTELLIGENCE_SHA256SUMS",digest(prospective["INTELLIGENCE_SHA256SUMS"]),
                    ("SHA256SUMS","intelligence-functional/SHA256SUMS","intelligence-performance/SHA256SUMS",
                     "intelligence-acceptance.json"))
    for name in ("SHA256SUMS","intelligence-functional/SHA256SUMS","intelligence-performance/SHA256SUMS"):
        read_manifest(e,name,digest(intelligence[name]))
    design=read_manifest(e,"prospective/SHA256SUMS",digest(prospective["prospective/SHA256SUMS"]))
    provider=read_manifest(e,"provider/SHA256SUMS",LOCAL_PINS["provider/SHA256SUMS"])
    for prefix,rows in (("prospective",design),("provider",provider)):
        require(rows[prefix+"/revision.txt"].decode().strip()==REVISION
                and rows[prefix+"/consolidated.json"]==rows[prefix+"/repeated.json"],
                "local repetition or revision mismatch")
    p=json.loads(prospective["prospective-acceptance.json"])
    i=json.loads(intelligence["intelligence-acceptance.json"])
    for row,status in ((p,"PASS_LOCAL_DESIGN_FIXTURES_ONLY"),(i,"PASS_LOCAL_FIXTURE_ACCEPTANCE_ONLY")):
        require(row["status"]==status and row["source_revision"]==REVISION
                and all(row[k] is False for k in ("research_admission","production_admission","release_authorized"))
                and all(type(row[k]) is int and row[k]==0 for k in
                        ("model_calls","actual_api_spend","economic_evaluations","real_orders"))
                and row["promotion"]=="BLOCKED","upstream local acceptance mismatch")
    require(p["holdout_release_authorized"] is False and p["fixture_cases"]==60
            and p["accepted_cases"]==16 and p["blocked_cases"]==44,"prospective coverage mismatch")
    require(json.loads(provider["provider/consolidated.json"])==host["provider"],
            "local and hosted provider reports differ")
    money=read_manifest(e,"monetary/SHA256SUMS",required=("policy.json","qualification.json","repeated.json"))
    require(money["monetary/qualification.json"]==money["monetary/repeated.json"],
            "local monetary repetition mismatch")
    monetary=json.loads(money["monetary/qualification.json"])
    money_check(monetary)
    require(monetary==host["monetary"]
            and json.loads(money["monetary/policy.json"])["sha256"]==monetary["policy_sha256"],
            "local and hosted monetary reports differ")
    return dict(sorted(e.checked.items()))

def test_batch():
    suite=unittest.TestSuite()
    expected=(5,7,5,5)
    for pattern,count in zip(PATTERNS,expected):
        group=unittest.defaultTestLoader.discover("tests",pattern=pattern)
        require(group.countTestCases()==count,"focused test inventory mismatch: "+pattern)
        suite.addTests(group)
    stream=io.StringIO()
    result=unittest.TextTestRunner(stream=stream,verbosity=2).run(suite)
    return result,stream.getvalue()

def write_json(path,row):
    with path.open("x",encoding="utf-8") as f:
        json.dump(row,f,sort_keys=True,indent=2)
        f.write("\n")

def git(*args):
    return subprocess.check_output(["git",*args],text=True).strip()

def final_report(revision,r7,r8,host_hashes,local_hashes,test_count):
    require(r7["status"]=="EVIDENCE_RECONCILED_INDEPENDENT_REVIEW_REQUIRED"
            and r8["status"]=="NATIVE_IDENTITIES_RECONCILED_PROVENANCE_UNVERIFIED",
            "review completion mismatch")
    for r in (r7,r8):
        require(r["source_commit"]==REVISION and r["security_gate"]=="BLOCKED"
                and r["promotion"]=="BLOCKED" and r["release_authorized"] is False
                and r["research_admission"] is False and r["production_admission"] is False
                and r["verified_fixes"]==r["verified_not_affected"]==r["waivers"]==0,
                "review authority mismatch")
    require(test_count==22,"focused test completion mismatch")
    return {"classification":"CONSOLIDATED_ENGINEERING_REVIEW_ONLY",
            "status":"PASS_OFFLINE_REVIEW_ADMISSION_BLOCKED","review_revision":revision,
            "qualified_fixture_revision":REVISION,"alpine_image_id":ALPINE,"scratch_image_id":SCRATCH,
            "focused_tests_passed":test_count,"provider_cases":219,"monetary_cases":13,
            "prospective_cases":60,"blocking_occurrences":r7["blocking_occurrences"],
            "native_count":r8["native_count"],"unattributed_native_count":r8["unattributed_native_count"],
            "verified_build_provenance":0,"verified_fixes":0,"verified_not_affected":0,"waivers":0,
            "independent_physical_host_recovery":"UNVERIFIED","independent_security_approval":"REQUIRED",
            "outstanding_blockers":list(BLOCKERS),"hosted_evidence_sha256":host_hashes,
            "local_evidence_sha256":local_hashes,"provider_connected":False,"credential_loaded":False,
            "actual_api_spend":0,"model_calls":0,"economic_evaluations":0,"real_orders":0,
            "new_attempts_authorized":0,"holdout_release_authorized":False,"research_admission":False,
            "production_admission":False,"release_authorized":False,"security_gate":"BLOCKED",
            "promotion":"BLOCKED"}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--hosted",required=True,type=Path)
    p.add_argument("--local",required=True,type=Path)
    p.add_argument("--output",required=True,type=Path)
    args=p.parse_args()
    os.umask(0o077)
    root=Path(git("rev-parse","--show-toplevel")).resolve()
    require(Path.cwd().resolve()==root and not git("status","--porcelain"),"clean checkout root required")
    revision=git("rev-parse","HEAD")
    require(args.output.is_absolute(),"absolute output path required")
    out=args.output.resolve()
    inputs=[args.hosted.resolve(strict=True),args.local.resolve(strict=True),root]
    require(all(out!=x and x not in out.parents and out not in x.parents for x in inputs),
            "separate evidence output required")
    out.mkdir(mode=0o700)
    result,log=test_batch()
    (out/"focused-tests.log").write_text(log)
    require(result.wasSuccessful() and not result.skipped and result.testsRun==22,
            "focused tests failed or skipped; inspect focused-tests.log")
    host,host_hashes=hosted_review(args.hosted)
    local_hashes=local_review(args.local,host)
    r7=advisory_review(args.hosted)
    r8=native_review(args.hosted)
    write_json(out/"r7-advisory-scope.json",r7)
    write_json(out/"r8-native-provenance.json",r8)
    require(git("rev-parse","HEAD")==revision and not git("status","--porcelain"),
            "checkout changed during review")
    report=final_report(revision,r7,r8,host_hashes,local_hashes,result.testsRun)
    write_json(out/"r10-acceptance.json",report)
    files=sorted(out.iterdir())
    with (out/"SHA256SUMS").open("x") as f:
        for file in files:
            f.write(digest(file.read_bytes())+"  "+file.name+"\n")
    print(json.dumps({k:v for k,v in report.items() if not k.endswith("_evidence_sha256")},sort_keys=True,indent=2))

if __name__=="__main__":
    main()
