"""Compare blocking scanner records to Debian source-package advisories; no waiver."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

def source_map(raw):
    result={}
    for line in raw.splitlines():
        name,binary_version,source,source_version=line.split("\t")
        if not all((name,binary_version,source,source_version)) or name in result:
            raise ValueError("invalid source package inventory")
        result[name]=(binary_version,source,source_version)
    if not result:
        raise ValueError("empty source inventory")
    return result

def compare(triage,sources,tracker):
    if not isinstance(tracker,dict) or not tracker:
        raise ValueError("invalid Debian tracker data")
    rows=[]
    for group in triage["affected_package_groups"]:
        name=group["package"]
        if group["class"]!="os-pkgs" or name not in sources:
            raise ValueError("missing source package identity")
        binary_version,source,version=sources[name]
        if binary_version!=group["installed_version"]:
            raise ValueError("scanner and actual package version differ")
        for f in group["findings"]:
            advisory=tracker.get(source,{}).get(f["id"])
            release=(advisory or {}).get("releases",{}).get("trixie")
            status=release.get("status") if isinstance(release,dict) else None
            fixed=release.get("fixed_version") if isinstance(release,dict) else None
            if not status:
                assessment="TRACKER_COVERAGE_MISSING"
            elif status=="resolved" and fixed and fixed!="0":
                rc=subprocess.run(["dpkg","--compare-versions",version,"ge",fixed],check=False).returncode
                if rc not in (0,1):
                    raise ValueError("invalid Debian version comparison")
                assessment="TRACKER_REPORTS_INSTALLED_FIXED" if rc==0 else "TRACKER_REPORTS_NEWER_FIX"
            elif status=="resolved":
                assessment="TRACKER_RESOLVED_WITHOUT_FIXED_VERSION"
            else:
                assessment="TRACKER_STATUS_REQUIRES_REVIEW"
            rows.append({"binary_package":name,"binary_version":binary_version,
                         "source_package":source,"source_version":version,
                         "id":f["id"],"scanner_severity":f["severity"],
                         "scanner_fixed_version":f["fixed_version"],
                         "tracker_status":status,"tracker_fixed_version":fixed,
                         "tracker_urgency":release.get("urgency") if isinstance(release,dict) else None,
                         "assessment":assessment,"advisory":advisory})
    if len(rows)!=triage["blocking_occurrences"]:
        raise ValueError("blocking occurrence count mismatch")
    counts={}
    for row in rows:
        counts[row["assessment"]]=counts.get(row["assessment"],0)+1
    return {"classification":"DEBIAN_TRACKER_CROSSCHECK_ONLY",
            "source_commit":triage["source_commit"],"image_id":triage["image_id"],
            "scan_sha256":triage["scan_sha256"],"blocking_occurrences":len(rows),
            "distinct_source_advisories":len({(r["source_package"],r["id"]) for r in rows}),
            "assessment_counts":counts,"rows":rows,"waivers":0,
            "release_authorized":False,"production_admission":False}

def main(root,tracker_path):
    root=Path(root)
    raw=Path(tracker_path).read_bytes()
    if not 0<len(raw)<=128*1024*1024:
        raise ValueError("tracker evidence size limit")
    triage_raw=(root/"vulnerability-triage.json").read_bytes()
    source_raw=(root/"source-packages.tsv").read_bytes()
    result=compare(json.loads(triage_raw),source_map(source_raw.decode()),json.loads(raw))
    result.update(tracker_sha256=sha256(raw).hexdigest(),
                  triage_sha256=sha256(triage_raw).hexdigest(),
                  source_packages_sha256=sha256(source_raw).hexdigest())
    (root/"debian-review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k!="rows"},sort_keys=True))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("root")
    p.add_argument("tracker")
    a=p.parse_args()
    main(a.root,a.tracker)
