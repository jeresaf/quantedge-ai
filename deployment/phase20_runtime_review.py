"""Reconcile current exact-image scanner observations; never infer a fix from absence."""
import argparse
import hashlib
import json
import re
from pathlib import Path
from . import vulnerability_gate,phase20_archive_identity as identity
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
    archive=(root/"image-archive.sha256").read_text().strip()
    require(re.fullmatch("[0-9a-f]{64}",archive) is not None and
            (root/"secondary-archive.sha256").read_text().split()[0]==archive,"archive identity mismatch")
    witness,witness_hash=read(root,"archive-identity.json")
    inspect,inspect_hash=read(root,"image-inspect.json")
    binding=identity.bind(witness,inspect,image,archive,tr,sy,gr)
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
    source_raw=(root/"source-packages.tsv").read_bytes()
    sources={(n,v):(source,sv) for n,v,source,sv in (line.split("\t") for line in source_raw.decode().splitlines())}
    require(set(sources)==installed,"source package inventory mismatch")
    groups={}
    for r in rows.values():
        key=(r["package"].split(":")[0],r["version"])
        source,version=sources.get(key,("UNATTRIBUTED_OR_HISTORICAL",r["version"]))
        k=(source,version)
        group=groups.setdefault(k,{"source_package":source,"source_version":version,"findings":[]})
        group["findings"].append({"id":r["id"],"package":r["package"],"installed_version":r["version"],
                                  "engines":sorted({x["engine"] for x in r["observations"]}),
                                  "reported_fix":any(x["reported_fix"] for x in r["observations"]),
                                  "disposition":"OPEN_UNVERIFIED"})
    body={"classification":"PHASE20_CURRENT_RUNTIME_OBSERVATIONS_ONLY","candidate_commit":commit,
          "image_id":build["image_id"],"base":build["resolved_base"],"image_archive_sha256":archive,"archive_config_id":binding["archive_config_id"],"archive_identity_witness_sha256":witness_hash,"source_package_inventory_sha256":hashlib.sha256(source_raw).hexdigest(),"source_package_review":[groups[k] for k in sorted(groups)],"scan_hashes":{"build":bh,"trivy":th,"syft":sh,"grype":gh,"secondary":secondary_hash,"image_inspect":inspect_hash},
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
