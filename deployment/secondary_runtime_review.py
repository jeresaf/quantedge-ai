"""Secondary scanner evidence reconciliation, never admission authority."""
import hashlib
import json
import sys
from pathlib import Path

def assess(apk, syft, grype):
    expected = {tuple(line.split("\t")[:2]) for line in apk.splitlines() if line.strip()}
    if not expected or any(len(p)!=2 for p in expected):
        raise ValueError("invalid installed inventory")
    artifacts = syft["artifacts"]
    matches = grype["matches"]
    if not isinstance(artifacts,list) or not isinstance(matches,list):
        raise ValueError("invalid scanner report")
    actual = {(a["name"],a["version"]) for a in artifacts if a["type"]=="apk"}
    if not actual:
        raise ValueError("missing independent APK inventory")
    findings = []
    for m in matches:
        v,a=m["vulnerability"],m["artifact"]
        findings.append({"id":v["id"],"severity":v.get("severity","Unknown"),
                         "package":a["name"],"version":a["version"]})
    return {"classification":"SECONDARY_SCANNER_EVIDENCE_ONLY",
            "apk_count":len(expected),"syft_apk_count":len(actual),
            "missing_from_syft":sorted(expected-actual),"extra_in_syft":sorted(actual-expected),
            "grype_findings":findings,"grype_match_count":len(findings),
            "coverage":"UNVERIFIED","production_admission":False,"release_authorized":False}

def main(root):
    root=Path(root)
    names=("os-packages.tsv","syft.json","grype.json","grype-db-status.json","grype-db.sha256","secondary-archive.sha256")
    raw={n:(root/n).read_bytes() for n in names}
    result=assess(raw[names[0]].decode(),json.loads(raw[names[1]]),json.loads(raw[names[2]]))
    result["evidence_sha256"]={n:hashlib.sha256(v).hexdigest() for n,v in raw.items()}
    result["image_id"]=json.loads((root/"build-evidence.json").read_text())["image_id"]
    (root/"secondary-review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":
    main(sys.argv[1])
