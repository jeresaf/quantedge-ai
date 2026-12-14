"""Experimental comparison only: no security, release or research authority."""
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

def findings(report):
    if not isinstance(report.get("matches"),list):
        raise ValueError("missing scanner observations")
    return [{"id":m["vulnerability"]["id"],"package":m["artifact"]["name"],
             "version":m["artifact"]["version"],"severity":m["vulnerability"].get("severity","Unknown"),
             "fixes":(m["vulnerability"].get("fix") or {}).get("versions",[])}
            for m in report["matches"]]

def compare(old,new):
    def keys(rows):
        return Counter((r["id"],r["package"]) for r in rows)
    a,b=keys(old),keys(new)
    def render(c):
        return [{"id":k[0],"package":k[1],"occurrences":v} for k,v in sorted(c.items())]
    return {"shared_id_package_occurrences":sum((a&b).values()),
            "baseline_only":render(a-b),"candidate_only":render(b-a),
            "absence_is_not_verified_fix":True}

def assess(series,commit):
    if not re.fullmatch("[0-9a-f]{40}",commit) or set(series)!={"313","314"}:
        raise ValueError("invalid comparison identity")
    rows={}
    for key,entry in series.items():
        build=entry["build"]
        runtime=entry["runtime"]
        if build["source_commit"]!=commit or not re.fullmatch(r"sha256:[0-9a-f]{64}",build["image_id"]):
            raise ValueError("image identity mismatch")
        if not re.fullmatch(r"(?:python|docker.io/library/python)@sha256:[0-9a-f]{64}",build["resolved_base"]):
            raise ValueError("immutable base required")
        expected="3.13.18" if key=="313" else "3.14.11"
        if runtime["python"]!=expected or not runtime["alpine"].startswith("3.25."):
            raise ValueError("unexpected runtime version")
        scan=entry["trivy"]
        if scan["source_commit"]!=commit or scan["image_id"]!=build["image_id"]:
            raise ValueError("scan identity mismatch")
        first,restart,verified=(entry[n] for n in ("first","restart","verified"))
        if first["outcomes"]!={"COMPLETE":1} or restart["outcomes"]!={"IDLE":1}:
            raise ValueError("signed service outcomes differ")
        if any(r.get("production_admission") is not False or r.get("real_orders")!=0 for r in (first,restart,verified)):
            raise ValueError("unexpected authority or real orders")
        observed=findings(entry["grype"])
        installed={(l.split("\t")[0],l.split("\t")[1]) for l in entry["apk"].splitlines() if l.strip()}
        catalog={(r["name"],r["version"]) for r in entry["syft"]["artifacts"] if r["type"]=="apk"}
        if not installed or not catalog:
            raise ValueError("missing package inventory")
        rows[key]={"image_id":build["image_id"],"resolved_base":build["resolved_base"],
                   "runtime":runtime,"regression_exit":entry["regression_exit"],
                   "signed_service":"PASS","trivy_counts":scan["counts"],
                   "grype_findings":observed,"apk_missing_from_syft":sorted(installed-catalog),
                   "apk_extra_in_syft":sorted(catalog-installed)}
    status="PASS" if all(r["regression_exit"]==0 for r in rows.values()) else "REQUIRES_REVIEW"
    return {"classification":"EXPERIMENTAL_PYTHON_SERIES_COMPARISON_ONLY",
            "source_commit":commit,"compatibility_status":status,"runtimes":rows,
            "finding_comparison":compare(rows["313"]["grype_findings"],rows["314"]["grype_findings"]),
            "security_gate":"BLOCKED","scanner_coverage":"UNVERIFIED",
            "production_admission":False,"research_admission":False,"release_authorized":False,"real_orders":0}

def main(root,commit):
    root=Path(root)
    series={}
    raw={}
    mapping={"build":"build-evidence.json","runtime":"runtime.json","trivy":"security-decision.json",
             "grype":"grype.json","syft":"syft.json","first":"first.json","restart":"restart.json",
             "verified":"signed-verification.json","apk":"os-packages.tsv","regression_exit":"regression.exit"}
    for key in ("313","314"):
        entry={}
        for name,file in mapping.items():
            path=key+"/"+file
            raw[path]=(root/path).read_bytes()
            entry[name]=raw[path].decode() if name=="apk" else int(raw[path]) if name=="regression_exit" else json.loads(raw[path])
        for file in ("regression.log","archive.sha256","vulnerabilities.json","scanner.log"):
            path=key+"/"+file
            raw[path]=(root/path).read_bytes()
        series[key]=entry
    for path in ("grype-db-status.json","grype-db.sha256","trivy-version.txt","grype-version.txt","syft-version.txt","candidate-resolved-base.txt"):
        raw[path]=(root/path).read_bytes()
    if series["314"]["build"]["resolved_base"]!=raw["candidate-resolved-base.txt"].decode().strip():
        raise ValueError("candidate base identity differs")
    r=assess(series,commit)
    r["evidence_sha256"]={k:hashlib.sha256(v).hexdigest() for k,v in raw.items()}
    (root/"comparison.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(json.dumps(r,sort_keys=True))
    if r["compatibility_status"]!="PASS":
        raise SystemExit(1)

if __name__=="__main__":
    main(*sys.argv[1:])
