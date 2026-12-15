"""Bind existing scanner and component review records to an open review queue."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

NAMES=("alpine/combined-security.json","scratch/component-review.json",
       "stdlib-usage-review.json","qualification-summary.json")

def require(ok,message):
    if not ok:
        raise ValueError(message)

def key(row):
    result=tuple(row[k] for k in ("id","package","version"))
    require(all(type(v) is str and v for v in result),"incomplete finding identity")
    return result

def assess(combined,components,stdlib,summary,commit):
    require(bool(re.fullmatch("[0-9a-f]{40}",commit)),"invalid revision")
    for row in (combined,components,stdlib,summary):
        require(row["source_commit"]==commit,"revision mismatch")
        require(row["security_gate"]=="BLOCKED" and row["release_authorized"] is False
                and row["production_admission"] is False,"unexpected admission")
    require(combined["image_id"]==components["source_image_id"]==stdlib["source_image_id"]
            ==summary["alpine_image_id"],"source image mismatch")
    require(components["image_id"]==stdlib["image_id"]==summary["scratch_image_id"],
            "scratch image mismatch")
    require(summary["verified_fixes"]==summary["verified_not_affected"]==0 and
            stdlib["waivers"]==components["waivers"]==0,"unexpected disposition")
    findings={key(r):r for r in combined["findings"]}
    require(len(findings)==len(combined["findings"])==combined["finding_count"]
            ==summary["combined_alpine_findings"],"finding inventory mismatch")
    blocking={k for k,r in findings.items() if any(o["severity"] in ("HIGH","CRITICAL","UNKNOWN")
                                                  for o in r["observations"])}
    inherited={key(r):r for r in components["inherited_blockers"]}
    require(set(inherited)==blocking and len(inherited)==len(components["inherited_blockers"])
            ==summary["blocking_occurrences"]==combined["blocking_occurrences"],"blocker inventory mismatch")
    require(sorted({k[0] for k in blocking})==summary["blocking_ids"]==combined["distinct_blocking_ids"],
            "blocking advisory mismatch")
    comparison=stdlib["scanner_comparison"]
    scratch=Counter(key(r) for r in comparison["scratch_observations"])
    require(sum(scratch.values())==comparison["scratch_occurrences"]==summary["scratch_grype_matches"],
            "scratch observation mismatch")
    rows=[]
    for ident in sorted(set(findings)|set(scratch)):
        cve,package,version=ident
        source=findings.get(ident)
        matched=inherited.get(ident)
        if matched is not None:
            require(matched["waived"] is False,"unexpected waiver")
        scope=("SQLITE_CLI_SCOPE_REQUIRES_REVIEW" if cve=="CVE-2026-119586" else
               "BUSYBOX_AFFECTED_FUNCTION_REQUIRES_REVIEW" if cve in
               ("CVE-2026-38753","CVE-2026-38754","CVE-2026-38755") else
               "RUNTIME_ADVISORY_REQUIRES_REVIEW")
        rows.append({"id":cve,"package":package,"version":version,
                     "source_observations":source["observations"] if source else [],
                     "scratch_observation_count":scratch[ident],
                     "inherited_blocker":ident in blocking,
                     "component_review":matched,
                     "review_scope":scope,
                     "disposition":"OPEN_UNVERIFIED","waived":False})
    require(components["unattributed_native_count"]==summary["scratch_unattributed_native_count"],
            "native inventory count mismatch")
    return {"classification":"OPEN_RUNTIME_REVIEW_REGISTER_ONLY","source_commit":commit,
            "alpine_image_id":summary["alpine_image_id"],"scratch_image_id":summary["scratch_image_id"],
            "rows":rows,"review_rows":len(rows),"inherited_blockers":len(blocking),
            "scratch_observations":sum(scratch.values()),
            "unattributed_native_count":components["unattributed_native_count"],
            "native_provenance":"UNVERIFIED","scanner_coverage":"UNVERIFIED",
            "verified_fixes":0,"verified_not_affected":0,"waivers":0,
            "security_gate":"BLOCKED","research_admission":False,"production_admission":False,
            "release_authorized":False,"real_orders":0}

def main(root,commit):
    root=Path(root)
    raw={n:(root/n).read_bytes() for n in NAMES}
    combined,components,stdlib,summary=(json.loads(raw[n]) for n in NAMES)
    hashes={n:hashlib.sha256(v).hexdigest() for n,v in raw.items()}
    for n in NAMES[:-1]:
        require(summary["evidence_sha256"][n]==hashes[n],"consolidated evidence digest mismatch: "+n)
    result=assess(combined,components,stdlib,summary,commit)
    result["evidence_sha256"]=hashes
    with (root/"open-runtime-review.json").open("x") as out:
        json.dump(result,out,sort_keys=True,indent=2)
        out.write("\n")
    print(json.dumps({k:v for k,v in result.items() if k!="rows"},sort_keys=True))

if __name__=="__main__":
    main(*sys.argv[1:])
