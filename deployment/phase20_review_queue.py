"""Phase 20R3 reviewer queue: exact retained scans and Debian vendor tracker.

An observation, even an installed fixed-version comparison, is not a security
disposition. Never mark inherited findings or native binaries cleared.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
from . import phase20_runtime_review as runtime
from .debian_review import source_map
from .r7_advisory_scope_review import EXPECTED
from quantedge.experiment_registry import canonical,digest
from quantedge.point_in_time_fixture import AUTHORITY
from quantedge.phase20_register import require,candidate

CLASS="PHASE20_VENDOR_REVIEW_QUEUE_ONLY"
SCOPES=("research","dashboard")

def sha(raw):return hashlib.sha256(raw).hexdigest()
def advisory_status(tracker,source,version,ident):
    advisory=tracker.get(source,{}).get(ident)
    release=(advisory or {}).get("releases",{}).get("trixie")
    if not isinstance(release,dict) or not release.get("status"):
        status="TRACKER_COVERAGE_MISSING"
    elif release["status"]=="resolved":
        fixed=release.get("fixed_version")
        if fixed and fixed!="0":
            rc=subprocess.run(["dpkg","--compare-versions",version,"ge",fixed],check=False,timeout=5).returncode
            require(rc in (0,1),"Debian version comparison failed")
            status="TRACKER_REPORTS_INSTALLED_FIXED" if rc==0 else "TRACKER_REPORTS_NEWER_FIX"
        else:status="TRACKER_RESOLVED_WITHOUT_FIXED_VERSION"
    else:status="TRACKER_STATUS_REQUIRES_REVIEW"
    return {"assessment":status,"vendor_advisory":advisory}

def queue(reports,source_tables,tracker):
    require(set(reports)==set(source_tables)==set(SCOPES),"two exact runtime scopes required")
    require(type(tracker) is dict and bool(tracker),"nonempty vendor tracker required")
    rows={}
    for scope in SCOPES:
        report=reports[scope];sources=source_tables[scope]
        require(report["security_gate"]=="BLOCKED" and report["verified_fixes"]==report["verified_not_affected"]==report["waivers"]==0,
                "unexpected security authority")
        require(report["historical_blocking_occurrences"]==len(EXPECTED),"historical blocker drift")
        seen=set()
        for f in report["review_rows"]:
            ident,pkg,version=(f[k] for k in ("id","package","version"))
            key=(ident,pkg,version)
            require(key not in seen and f["disposition"]=="OPEN_UNVERIFIED" and f["waived"] is False,"duplicate or closed finding")
            seen.add(key)
            row=rows.setdefault(key,{"id":ident,"package":pkg,"version":version,"scopes":{},
                                     "disposition":"OPEN_UNVERIFIED","waived":False})
            name=pkg.split(":")[0];entry=sources.get(name)
            if key in EXPECTED:
                classification="HISTORICAL_RUNTIME_DISPOSITION_REQUIRED"
                source=None;sv=None;vendor=None
            elif entry and entry[0]==version:
                classification="DEBIAN_SOURCE_PACKAGE"
                source,sv=entry[1:]
                vendor=advisory_status(tracker,source,sv,ident)
            elif pkg=="python" and all(o["engine"]=="GRYPE" for o in f["observations"]):
                classification="NATIVE_PYTHON_UPSTREAM_REVIEW_REQUIRED"
                source=None;sv=None;vendor=None
            else:
                classification="UNATTRIBUTED_NATIVE_OR_PACKAGE_IDENTITY"
                source=None;sv=None;vendor=None
            row["scopes"][scope]={"image_id":report["image_id"],"observations":f["observations"],
                "classification":classification,"source_package":source,"source_version":sv,"vendor":vendor}
        require(EXPECTED<=seen,"missing inherited blocker")
    result=[rows[k] for k in sorted(rows)]
    counts=Counter();advisories={}
    for r in result:
        for scope,s in r["scopes"].items():
            counts[s["classification"]]+=1
            if s["vendor"] is None:continue
            key=(s["source_package"],s["source_version"],r["id"])
            a=advisories.setdefault(key,{"source_package":key[0],"source_version":key[1],"id":key[2],
                "vendor":s["vendor"],"affected_instances":[],"disposition":"OPEN_UNVERIFIED"})
            require(a["vendor"]==s["vendor"],"inconsistent vendor evidence")
            a["affected_instances"].append({"scope":scope,"binary_package":r["package"],"version":r["version"]})
    return {"rows":result,"source_advisories":[advisories[k] for k in sorted(advisories)],
            "scope_occurrence_counts":dict(counts),"distinct_review_rows":len(result),
            "distinct_source_advisories":len(advisories),
            "vendor_assessments":dict(Counter(a["vendor"]["assessment"] for a in advisories.values()))}

def review(root,tracker_path,commit):
    candidate(commit);root=Path(root);tracker_path=Path(tracker_path)
    require(tracker_path.is_file() and not tracker_path.is_symlink() and 0<tracker_path.stat().st_size<=128*1024*1024,
            "bounded vendor tracker required")
    raw=tracker_path.read_bytes();tracker=json.loads(raw)
    reports={};tables={};pins={}
    for scope in SCOPES:
        p=root/scope
        r,pin=runtime.read(p,"phase20-review.json")
        require(canonical(r)==canonical(runtime.reconcile(p,commit)),"retained runtime report reconstruction mismatch")
        tables[scope]=source_map((p/"source-packages.tsv").read_text())
        reports[scope]=r;pins[scope]=pin
    result=queue(reports,tables,tracker)
    body={"classification":CLASS,"candidate_commit":commit,"vendor_tracker_sha256":sha(raw),
          "vendor_tracker_url":"https://security-tracker.debian.org/tracker/data/json",
          "runtime_review_file_sha256":pins,"remediation_observations":{s:reports[s]["targeted_remediation"] for s in SCOPES},
          **result,"verified_fixes":0,"verified_not_affected":0,"waivers":0,"security_gate":"BLOCKED",
          "independent_review":"NOT_ESTABLISHED",**AUTHORITY}
    return dict(body,sha256=digest(body))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("root",type=Path)
    p.add_argument("--tracker",type=Path,required=True);p.add_argument("--commit",required=True)
    p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    r=review(a.root,a.tracker,a.commit)
    with a.output.open("x") as f:f.write(canonical(r)+"\n")
    print(canonical({k:r[k] for k in ("distinct_review_rows","distinct_source_advisories",
          "scope_occurrence_counts","vendor_assessments","security_gate","sha256")}))
if __name__=="__main__":main()
