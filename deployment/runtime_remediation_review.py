"""Group scanner blockers for remediation without inferring fixes from availability."""
import hashlib
import json
import sys
from pathlib import Path

def assess(combined, secdb, probe_status):
    if probe_status not in ("AVAILABLE","UNAVAILABLE"):
        raise ValueError("invalid probe state")
    packages=secdb["installed_packages"]
    groups={}
    for finding in combined["findings"]:
        critical=[o for o in finding["observations"] if o["severity"] in ("HIGH","CRITICAL","UNKNOWN")]
        if not critical:
            continue
        name=finding["package"]
        p=packages.get(name)
        if p is not None and p["version"]!=finding["version"]:
            raise ValueError("installed package version mismatch")
        origin=p["origin"] if p else name
        key=(finding["id"],origin)
        row=groups.setdefault(key,{"id":finding["id"],"origin":origin,"packages":[],
            "reported_fix_versions":set(),"observations":[]})
        row["packages"].append({"name":name,"version":finding["version"]})
        for o in finding["observations"]:
            row["reported_fix_versions"].update(o["reported_fixes"])
            row["observations"].append({"package":name,**o})
    blockers=[]
    for key,row in sorted(groups.items()):
        row["reported_fix_versions"]=sorted(row["reported_fix_versions"])
        row["remediation_status"]=("REPORTED_FIX_REQUIRES_VALIDATION"
            if row["reported_fix_versions"] else "NO_SCANNER_REPORTED_FIX")
        blockers.append(row)
    if sum(len(r["packages"]) for r in blockers)!=combined["blocking_occurrences"]:
        raise ValueError("blocker count mismatch")
    return {"classification":"REMEDIATION_REVIEW_ONLY","blockers":blockers,
            "distinct_origin_blockers":len(blockers),"blocking_occurrences":combined["blocking_occurrences"],
            "package_probe_status":probe_status,"package_availability_is_fix_evidence":False,
            "verified_fixes":0,"waivers":0,"security_gate":"BLOCKED",
            "release_authorized":False,"production_admission":False}

def main(root):
    root=Path(root)
    names=("combined-security.json","secdb-review.json","apk-policy.txt",
           "apk-policy.log","apk-policy-status.txt")
    raw={n:(root/n).read_bytes() for n in names}
    combined=json.loads(raw[names[0]])
    result=assess(combined,json.loads(raw[names[1]]),raw[names[-1]].decode().strip())
    result.update(image_id=combined["image_id"],source_commit=combined["source_commit"],
                  evidence_sha256={n:hashlib.sha256(v).hexdigest() for n,v in raw.items()})
    (root/"remediation-review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main(sys.argv[1])
