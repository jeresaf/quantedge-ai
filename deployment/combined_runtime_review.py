"""Conservative union of scanner findings; never grants admission."""
import hashlib
import json
import sys
from pathlib import Path

def assess(trivy, grype, inventory, coverage, secdb, thresholds):
    if trivy.get("SchemaVersion") != 2 or not isinstance(trivy.get("Results"), list) or not any(
            r.get("Class") == "os-pkgs" for r in trivy["Results"]):
        raise ValueError("OS scan required")
    if not isinstance(grype.get("matches"), list):
        raise ValueError("Grype matches required")
    rows = {}
    def add(source, ident, package, version, severity, fixes, state, namespace):
        if not all(isinstance(v,str) and v for v in (ident,package,version)):
            raise ValueError("incomplete finding identity")
        if not isinstance(fixes,list) or not all(isinstance(v,str) for v in fixes):
            raise ValueError("invalid fix metadata")
        key = (ident,package,version)
        severity = str(severity).upper()
        if severity not in ("NEGLIGIBLE","LOW","MEDIUM","HIGH","CRITICAL"):
            severity = "UNKNOWN"
        row = rows.setdefault(key,{"id":ident,"package":package,"version":version,"observations":[]})
        row["observations"].append({"source":source,"severity":severity,"reported_fixes":fixes,
                                    "fix_state":state,"namespace":namespace})
    for result in trivy["Results"]:
        for v in result.get("Vulnerabilities") or []:
            fixed=v.get("FixedVersion") or ""
            add("trivy",v["VulnerabilityID"],v["PkgName"],v["InstalledVersion"],
                v.get("Severity","UNKNOWN"),[fixed] if fixed else [],
                v.get("Status"),result.get("Type"))
    for match in grype["matches"]:
        v,a=match["vulnerability"],match["artifact"]
        fix=v.get("fix") or {}
        add("grype",v["id"],a["name"],a["version"],v.get("severity","UNKNOWN"),
            fix.get("versions") or [],fix.get("state"),v.get("namespace"))
    findings=sorted(rows.values(),key=lambda r:(r["id"],r["package"],r["version"]))
    blockers=[r for r in findings if any(o["severity"] in ("HIGH","CRITICAL","UNKNOWN")
                                         for o in r["observations"])]
    reasons=["INDEPENDENT_SECURITY_APPROVAL_REQUIRED"]
    if blockers: reasons.append("SCANNER_BLOCKERS")
    if inventory.get("missing_from_syft") != [] or inventory.get("extra_in_syft") != []:
        reasons.append("PACKAGE_INVENTORY_MISMATCH")
    if coverage.get("independent_coverage_verified") is not True:
        reasons.append("SCANNER_COVERAGE_UNVERIFIED")
    if any(secdb.get("feeds",{}).get(k,{}).get("status")!="PARSED" for k in ("main","community")):
        reasons.append("ADVISORY_FEED_INCOMPLETE")
    counts=thresholds.get("counts",{})
    if not isinstance(thresholds.get("rows"),list) or not thresholds["rows"]:
        reasons.append("ADVISORY_COMPARISONS_INCOMPLETE")
    if any(counts.get(k,0) for k in ("INSTALLED_BELOW_FIX","ZERO_THRESHOLD_REQUIRES_REVIEW","VERSION_COMPARISON_FAILED")):
        reasons.append("ADVISORY_THRESHOLDS_REQUIRE_REVIEW")
    return {"classification":"COMBINED_SECURITY_REVIEW_ONLY","security_gate":"BLOCKED",
            "reasons":reasons,"finding_count":len(findings),"blocking_occurrences":len(blockers),
            "distinct_blocking_ids":sorted({r["id"] for r in blockers}),
            "findings":findings,"release_authorized":False,"production_admission":False}

def main(root):
    root=Path(root)
    names=("vulnerabilities.json","grype.json","secondary-review.json","coverage.json",
           "secdb-review.json","version-review.json","build-evidence.json")
    raw={n:(root/n).read_bytes() for n in names}
    parsed={n:json.loads(v) for n,v in raw.items()}
    image=parsed[names[-1]]["image_id"]
    if any(parsed[n].get("image_id")!=image for n in ("secondary-review.json","version-review.json")):
        raise ValueError("image identity mismatch")
    result=assess(*(parsed[n] for n in names[:-1]))
    result.update(image_id=image,source_commit=parsed[names[-1]]["source_commit"],
                  evidence_sha256={n:hashlib.sha256(v).hexdigest() for n,v in raw.items()})
    (root/"combined-security.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main(sys.argv[1])
