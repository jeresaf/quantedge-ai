"""Reconcile current exact-image scanner observations; never infer a fix from absence."""
import argparse
import hashlib
import json
import re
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
    image=build["image_id"]
    require(re.fullmatch("sha256:[0-9a-f]{64}",image) is not None and
            tr["Metadata"]["ImageID"]==sy["source"]["metadata"]["imageID"]==gr["source"]["target"]["imageID"]==image,
            "scanner image identity mismatch")
    archive=(root/"image-archive.sha256").read_text().strip()
    require(re.fullmatch("[0-9a-f]{64}",archive) is not None and
            (root/"secondary-archive.sha256").read_text().split()[0]==archive,"archive identity mismatch")
    secondary,secondary_hash=read(root,"secondary-review.json")
    require(secondary["image_id"]==image and secondary["evidence_sha256"]["syft.json"]==sh and
            secondary["evidence_sha256"]["grype.json"]==gh and secondary["coverage"]=="UNVERIFIED",
            "secondary evidence linkage mismatch")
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
    sy_names={(x["name"],x["version"]) for x in sy["artifacts"] if x["type"]=="deb"}
    installed={(n.split(":")[0],v) for n,v,arch in (line.split("\t") for line in (root/"os-packages.tsv").read_text().splitlines())}
    require(bool(installed),"installed inventory required")
    require(bool(sy_names) and secondary["deb_count"]==len(installed) and secondary["syft_deb_count"]==len(sy_names),
            "Debian scanner coverage mismatch")
    coverage=sorted([list(x) for x in installed-sy_names])
    require(secondary["missing_from_syft"]==coverage,"Debian identity gaps mismatch")
    shadow_version="1:4.17.5-0+deb13u1"
    require(all((p,shadow_version) in installed for p in ("passwd","login.defs")),"DSA-6714-1 candidate version not installed")
    target="CVE-2026-150246"
    remaining=[r for r in rows.values() if r["id"]==target and r["package"] in ("passwd","login.defs")]
    remediation={"advisory":"DSA-6714-1","id":target,"candidate_version":shadow_version,
                 "installed_candidate_versions_verified":True,"scanner_occurrences":len(remaining),
                 "disposition":"PENDING_INDEPENDENT_REVIEW"}
    body={"classification":"PHASE20_CURRENT_RUNTIME_OBSERVATIONS_ONLY","candidate_commit":commit,
          "image_id":build["image_id"],"base":build["resolved_base"],"image_archive_sha256":archive,"scan_hashes":{"build":bh,"trivy":th,"syft":sh,"grype":gh,"secondary":secondary_hash},
          "installed_os_package_count":len(installed),"syft_artifact_count":len(sy["artifacts"]),
          "os_package_identity_gaps":coverage,"syft_deb_count":len(sy_names),"targeted_remediation":remediation,"trivy_counts":decision["counts"],"grype_matches":len(gr["matches"]),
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
