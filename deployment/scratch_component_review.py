"""Correlate copied file inventory with source package identities. No waivers."""
import hashlib
import json
import sys
from pathlib import Path
from deployment.scratch_ownership_review import source_owners

def packages(raw):
    result={}
    for block in raw.split("\n\n"):
        fields={line[0]:line[2:] for line in block.splitlines()
                if len(line)>2 and line[1]==":" and line[0] in "PVo"}
        if not fields:
            continue
        name,version=fields["P"],fields["V"]
        if name in result:
            raise ValueError("duplicate source package")
        result[name]={"name":name,"version":version,"origin":fields.get("o",name)}
    return result

def assess(raw,manifest,inventory,security):
    owners=source_owners(raw)
    source=packages(raw)
    expected={r["path"]:{k:v for k,v in r.items() if k!="path"} for r in manifest}
    if len(expected)!=len(manifest):
        raise ValueError("duplicate manifest")
    actual={}
    native=[]
    by_package={n:[] for n in source}
    unowned=[]
    for row in inventory["files"]:
        path=row["path"]
        if path in actual or path not in expected:
            raise ValueError("invalid file inventory identity")
        identity={"link":row["link"]} if row["kind"]=="symlink" else {"sha256":row["sha256"]}
        if identity!=expected[path] or row["kind"] not in ("elf","regular","symlink"):
            raise ValueError("inventory differs from manifest")
        actual[path]=row
        matches=sorted(owners.get(path,set()))
        for name in matches:
            by_package[name].append(path)
        if row["kind"]=="elf":
            native.append({"path":path,"sha256":row["sha256"],"source_packages":matches,
                           "attribution":"SOURCE_PATH_MATCH_ONLY" if matches else "UNATTRIBUTED_NATIVE"})
        if not matches:
            unowned.append(path)
    if set(actual)!=set(expected):
        raise ValueError("incomplete file inventory")
    retained=[{**source[n],"matched_paths":sorted(paths)} for n,paths in sorted(by_package.items()) if paths]
    blocked=[]
    for finding in security["findings"]:
        if not any(o["severity"] in ("HIGH","CRITICAL","UNKNOWN") for o in finding["observations"]):
            continue
        name=finding["package"]
        if name not in source or source[name]["version"]!=finding["version"]:
            status="SOURCE_PACKAGE_IDENTITY_UNRESOLVED"
        else:
            status="SOURCE_PATH_MATCHES_PRESENT" if by_package[name] else "NO_SOURCE_PATH_MATCHES_REQUIRES_REVIEW"
        blocked.append({"id":finding["id"],"package":name,"version":finding["version"],
                        "status":status,"matched_paths":sorted(by_package.get(name,[])),"waived":False})
    if len(blocked)!=security["blocking_occurrences"]:
        raise ValueError("inherited blocker accounting mismatch")
    return {"classification":"SCRATCH_FILE_COMPONENT_REVIEW_ONLY","files_accounted":len(actual),
            "source_package_count":len(source),"retained_source_packages":retained,
            "source_packages_without_path_matches":[source[n] for n,p in sorted(by_package.items()) if not p],
            "unowned_paths":sorted(unowned),"native_files":native,
            "unattributed_native_count":sum(not r["source_packages"] for r in native),
            "inherited_blockers":blocked,"verified_not_affected":0,"waivers":0,
            "coverage":"UNVERIFIED","security_gate":"BLOCKED","source_blockers_inherited":True,
            "production_admission":False,"release_authorized":False}

def main(root,image,commit):
    p=Path(root)
    names=("source-apk-installed.txt","assembled-files.json","file-inventory.json","inherited-source-security.json")
    raw={n:(p/n).read_bytes() for n in names}
    manifest=json.loads(raw[names[1]])
    inventory=json.loads(raw[names[2]])
    security=json.loads(raw[names[3]])
    if inventory["manifest_sha256"]!=hashlib.sha256(raw[names[1]]).hexdigest() or security["source_commit"]!=commit:
        raise ValueError("inventory lineage mismatch")
    r=assess(raw[names[0]].decode(),manifest,inventory,security)
    r.update(image_id=image,source_image_id=security["image_id"],source_commit=commit,
             python_runtime_version=inventory["python_runtime_version"],
             evidence_sha256={n:hashlib.sha256(v).hexdigest() for n,v in raw.items()})
    (p/"component-review.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:v for k,v in r.items() if k not in ("retained_source_packages","source_packages_without_path_matches","unowned_paths","native_files","inherited_blockers")}|{
        "retained_package_count":len(r["retained_source_packages"]),
        "native_file_count":len(r["native_files"]),
        "unowned_path_count":len(r["unowned_paths"]),
        "blocker_statuses":[{k:v for k,v in b.items() if k!="matched_paths"} for b in r["inherited_blockers"]]},sort_keys=True))

if __name__=="__main__":
    main(*sys.argv[1:])
