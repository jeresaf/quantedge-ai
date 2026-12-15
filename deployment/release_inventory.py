"""Build evidence inventory, not a vulnerability verdict or signed attestation."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.parse import quote

def build(commit, base, image, packages, python_packages, created, package_type="deb"):
    if package_type not in ("deb", "apk"):
        raise ValueError("unsupported package type")
    if not re.fullmatch("[0-9a-f]{40}",commit):
        raise ValueError("invalid source commit")
    if not re.fullmatch(r"[^\s]+@sha256:[0-9a-f]{64}",base) or not re.fullmatch(r"sha256:[0-9a-f]{64}",image):
        raise ValueError("immutable build identities required")
    entries=[]
    for line in packages.splitlines():
        name,version,arch=line.split("\t")
        if not name or not version or not arch:
            raise ValueError("invalid OS package")
        namespace = "deb/debian" if package_type == "deb" else "apk/alpine"
        entries.append((name,version,"pkg:"+namespace+"/"+quote(name.split(":")[0],safe="")+"@"+quote(version,safe="")+"?arch="+quote(arch,safe="")))
    for item in python_packages:
        name,version=item["name"],item["version"]
        entries.append((name,version,"pkg:pypi/"+quote(name.lower().replace("_","-"),safe="")+"@"+quote(version,safe="")))
    if not entries or len(entries)>10000:
        raise ValueError("invalid package inventory size")
    ids=set()
    packages_out=[]
    relations=[]
    for name,version,purl in sorted(entries):
        ident="SPDXRef-Package-"+sha256(purl.encode()).hexdigest()
        if ident in ids:
            raise ValueError("duplicate package identity")
        ids.add(ident)
        packages_out.append({"SPDXID":ident,"name":name,"versionInfo":version,
            "downloadLocation":"NOASSERTION","filesAnalyzed":False,
            "licenseConcluded":"NOASSERTION","licenseDeclared":"NOASSERTION",
            "copyrightText":"NOASSERTION",
            "externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":purl}]})
        relations.append({"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":ident})
    sbom={"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT",
          "name":"QuantEdge synthetic runtime package inventory",
          "documentNamespace":"https://quantedge.invalid/spdx/"+commit+"/"+image[7:],
          "creationInfo":{"created":created,"creators":["Tool: QuantEdge-release-inventory-1"]},
          "packages":packages_out,"relationships":relations}
    evidence={"schema":1,"source_commit":commit,"resolved_base":base,"image_id":image,
              "package_count":len(entries),"classification":"BUILD_INVENTORY_ONLY",
              "vulnerability_verdict":"NOT_EVALUATED","production_admission":False}
    return sbom,evidence

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("commit","base","image","os-packages","python-packages","output"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--package-type", choices=("deb","apk"), default="deb")
    a=p.parse_args()
    out=Path(a.output)
    out.mkdir(parents=True,exist_ok=True)
    created=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sbom,evidence=build(a.commit,a.base,a.image,Path(a.os_packages).read_text(),
                        json.loads(Path(a.python_packages).read_text()),created,a.package_type)
    raw=(json.dumps(sbom,sort_keys=True,indent=2)+"\n").encode()
    (out/"runtime.spdx.json").write_bytes(raw)
    evidence["sbom_sha256"]=sha256(raw).hexdigest()
    (out/"build-evidence.json").write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")

if __name__=="__main__":
    main()
