"""Experimental comparison only: no security, release or research authority."""
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

PINS={"313":"python@sha256:b47659d21a60135f52f162f9a9234784dcef99bdbaf6cd57c8486bfd0eddb29d","314":"python@sha256:fc403c2c50f4565c87acd31ec1c134cd3bbd7819a35f3018307515d7ed1f6c86"}

def package_inventory(text):
    rows={}
    for line in text.splitlines():
        name,version,arch=line.split("\t")
        if not name or not version or not arch or name in rows:
            raise ValueError("invalid or duplicate package identity")
        rows[name]=(version,arch)
    if not rows:
        raise ValueError("empty package inventory")
    return rows

def package_delta(old,new):
    a,b=package_inventory(old),package_inventory(new)
    return {"removed":sorted(a.keys()-b.keys()),"added":sorted(b.keys()-a.keys()),
            "changed":[{"name":n,"baseline":list(a[n]),"candidate":list(b[n])}
                       for n in sorted(a.keys()&b.keys()) if a[n]!=b[n]],
            "identical_count":sum(a[n]==b[n] for n in a.keys()&b.keys())}

def verify_pin(key,build,lineage):
    if build["resolved_base"]!=PINS[key]:
        raise ValueError("base differs from reviewed pin")
    if not isinstance(lineage,list) or len(lineage)!=2:
        raise ValueError("invalid platform lineage")
    parent,image=lineage
    for row in lineage:
        if row["Os"]!="linux" or row["Architecture"]!="amd64":
            raise ValueError("unexpected image platform")
    digest=PINS[key].split("@")[1]
    allowed={prefix+"@"+digest for prefix in ("python","library/python","docker.io/library/python")}
    if not allowed.intersection(parent.get("RepoDigests") or []):
        raise ValueError("base digest not observed")
    a,b=parent["RootFS"]["Layers"],image["RootFS"]["Layers"]
    if not a or len(b)<=len(a) or b[:len(a)]!=a:
        raise ValueError("base layer ancestry differs")
    return {"base_platform_id":parent["Id"],"derived_platform_id":image["Id"],
            "base_layer_count":len(a),"derived_layer_count":len(b),
            "layer_prefix_verified":True}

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
        lineage=verify_pin(key,build,entry["lineage"])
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
        installed={(name,version) for name,(version,arch) in package_inventory(entry["apk"]).items()}
        catalog={(r["name"],r["version"]) for r in entry["syft"]["artifacts"] if r["type"]=="apk"}
        if not installed or not catalog:
            raise ValueError("missing package inventory")
        rows[key]={"image_id":build["image_id"],"resolved_base":build["resolved_base"],
                   "platform_lineage":lineage,"runtime":runtime,"regression_exit":entry["regression_exit"],
                   "signed_service":"PASS","trivy_counts":scan["counts"],
                   "grype_findings":observed,"apk_missing_from_syft":sorted(installed-catalog),
                   "apk_extra_in_syft":sorted(catalog-installed)}
    status="PASS" if all(r["regression_exit"]==0 for r in rows.values()) else "REQUIRES_REVIEW"
    return {"classification":"EXPERIMENTAL_PYTHON_SERIES_COMPARISON_ONLY",
            "source_commit":commit,"compatibility_status":status,"runtimes":rows,
            "os_package_comparison":package_delta(series["313"]["apk"],series["314"]["apk"]),
            "finding_comparison":compare(rows["313"]["grype_findings"],rows["314"]["grype_findings"]),
            "security_gate":"BLOCKED","scanner_coverage":"UNVERIFIED",
            "production_admission":False,"research_admission":False,"release_authorized":False,"real_orders":0}

def main(root,commit):
    root=Path(root)
    series={}
    raw={}
    mapping={"lineage":"platform-lineage.json","build":"build-evidence.json","runtime":"runtime.json","trivy":"security-decision.json",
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
        if entry["trivy"]["scan_sha256"]!=hashlib.sha256(raw[key+"/vulnerabilities.json"]).hexdigest():
            raise ValueError("Trivy scan digest mismatch")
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
