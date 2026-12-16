"""Secondary scanner evidence reconciliation, never admission authority."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

def assess(apk, syft, grype, package_type="apk"):
    if package_type not in ("apk","deb"):
        raise ValueError("unsupported package family")
    expected = {tuple(line.split("\t")[:2]) for line in apk.splitlines() if line.strip()}
    if package_type=="deb":
        expected={(p[0].split(":")[0],p[1]) for p in expected if len(p)==2}
    if not expected or any(len(p)!=2 for p in expected):
        raise ValueError("invalid installed inventory")
    artifacts = syft["artifacts"]
    matches = grype["matches"]
    if not isinstance(artifacts,list) or not isinstance(matches,list):
        raise ValueError("invalid scanner report")
    actual = {(a["name"],a["version"]) for a in artifacts if a["type"]==package_type}
    if not actual:
        raise ValueError("missing independent "+package_type.upper()+" inventory")
    findings = []
    for m in matches:
        v,a=m["vulnerability"],m["artifact"]
        findings.append({"id":v["id"],"severity":v.get("severity","Unknown"),
                         "package":a["name"],"version":a["version"]})
    return {"classification":"SECONDARY_SCANNER_EVIDENCE_ONLY",
            package_type+"_count":len(expected),"syft_"+package_type+"_count":len(actual),
            "missing_from_syft":sorted(expected-actual),"extra_in_syft":sorted(actual-expected),
            "grype_findings":findings,"grype_match_count":len(findings),
            "coverage":"UNVERIFIED","production_admission":False,"release_authorized":False}

def main(root,package_type="apk"):
    root=Path(root)
    names=("os-packages.tsv","syft.json","grype.json","grype-db-status.json","grype-db.sha256","secondary-archive.sha256")
    raw={n:(root/n).read_bytes() for n in names}
    result=assess(raw[names[0]].decode(),json.loads(raw[names[1]]),json.loads(raw[names[2]]),package_type)
    result["evidence_sha256"]={n:hashlib.sha256(v).hexdigest() for n,v in raw.items()}
    result["image_id"]=json.loads((root/"build-evidence.json").read_text())["image_id"]
    (root/"secondary-review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("root");p.add_argument("--package-type",choices=("apk","deb"),default="apk")
    a=p.parse_args();main(a.root,a.package_type)
