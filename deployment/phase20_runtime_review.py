"""Reconcile current exact-image scanner observations; never infer a fix from absence."""
import argparse
import hashlib
import json
from pathlib import Path
from . import vulnerability_gate
from .r7_advisory_scope_review import EXPECTED
from quantedge.experiment_registry import canonical,digest
from quantedge.point_in_time_fixture import AUTHORITY
from quantedge.phase20_register import candidate,require

def read(root,name):
    p=root/name
    require(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=32*1024*1024,"bounded scan evidence required")
    raw=p.read_bytes();return json.loads(raw),hashlib.sha256(raw).hexdigest()
def reconcile(root,commit):
    candidate(commit);root=Path(root)
    build,bh=read(root,"build-evidence.json")
    tr,th=read(root,"vulnerabilities.json");sy,sh=read(root,"syft.json");gr,gh=read(root,"grype.json")
    require(build["source_commit"]==commit,"build candidate mismatch")
    decision=vulnerability_gate.assess(tr)
    require(type(sy["artifacts"]) is list and len(sy["artifacts"])>0 and type(gr["matches"]) is list,"secondary scanner inventory required")
    require(type(gr.get("source")) is dict,"secondary scanner source required")
    def add(rows,ident,pkg,version,engine,severity,fixed):
        require(all(type(x) is str and x for x in (ident,pkg,version)),"missing finding identity")
        row=rows.setdefault((ident,pkg,version),{"id":ident,"package":pkg,"version":version,"observations":[],
                            "disposition":"OPEN_UNVERIFIED","waived":False})
        row["observations"].append({"engine":engine,"severity":severity,"reported_fix":fixed})
    rows={}
    for ident,pkg,version in sorted(EXPECTED):add(rows,ident,pkg,version,"HISTORICAL_R5","HIGH",None)
    for result in tr["Results"]:
        for x in result.get("Vulnerabilities") or []:
            add(rows,x["VulnerabilityID"],x["PkgName"],x["InstalledVersion"],"TRIVY",x.get("Severity","UNKNOWN"),x.get("FixedVersion") or None)
    for x in gr["matches"]:
        v=x["vulnerability"];a=x["artifact"]
        add(rows,v["id"],a["name"],a["version"],"GRYPE",v.get("severity","Unknown").upper(),v.get("fix",{}).get("versions") or None)
    sy_names={(x["name"],x["version"]) for x in sy["artifacts"]}
    installed={(n.split(":")[0],v) for n,v,arch in (line.split("\t") for line in (root/"os-packages.tsv").read_text().splitlines())}
    require(bool(installed),"installed inventory required")
    coverage=sorted([list(x) for x in installed-sy_names])
    body={"classification":"PHASE20_CURRENT_RUNTIME_OBSERVATIONS_ONLY","candidate_commit":commit,
          "image_id":build["image_id"],"base":build["resolved_base"],"scan_hashes":{"build":bh,"trivy":th,"syft":sh,"grype":gh},
          "installed_os_package_count":len(installed),"syft_artifact_count":len(sy["artifacts"]),
          "os_package_identity_gaps":coverage,"trivy_counts":decision["counts"],"grype_matches":len(gr["matches"]),
          "historical_blocking_occurrences":len(EXPECTED),"review_rows":[rows[k] for k in sorted(rows)],
          "verified_fixes":0,"verified_not_affected":0,"waivers":0,"security_gate":"BLOCKED",
          "independent_scanner_coverage":"NOT_ESTABLISHED","provenance":"NOT_ESTABLISHED",**AUTHORITY}
    return dict(body,sha256=digest(body))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("root",type=Path);p.add_argument("--commit",required=True)
    a=p.parse_args();r=reconcile(a.root,a.commit)
    with (a.root/"phase20-review.json").open("x") as f:f.write(canonical(r)+"\n")
    print(canonical({k:r[k] for k in ("image_id","installed_os_package_count","syft_artifact_count","trivy_counts","grype_matches","security_gate")}))
if __name__=="__main__":main()
