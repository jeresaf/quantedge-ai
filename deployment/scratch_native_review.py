"""Static ELF metadata from verified copied bytes; not a loader or provenance proof."""
import hashlib
import json
import posixpath
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

def parse_readelf(text):
    needed=re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]\n]+)\]",text)
    sonames=re.findall(r"\(SONAME\)\s+Library soname: \[([^\]\n]+)\]",text)
    interpreters=re.findall(r"Requesting program interpreter: ([^\]\n]+)\]",text)
    if len(sonames)>1 or len(interpreters)>1:
        raise ValueError("ambiguous ELF metadata")
    if len(re.findall(r"\(NEEDED\)",text))!=len(needed):
        raise ValueError("unparsed dependency tag")
    return {"needed":needed,"soname":sonames[0] if sonames else None,
            "interpreter":interpreters[0] if interpreters else None,
            "search_paths":[{"tag":tag,"value":value} for tag,value in
                re.findall(r"\((RPATH|RUNPATH)\)\s+Library (?:rpath|runpath): \[([^\]\n]*)\]",text)],
            "machine":next((l.split(":",1)[1].strip() for l in text.splitlines() if l.strip().startswith("Machine:")),None)}

def resolve(path,manifest):
    seen=set()
    while path in manifest and "link" in manifest[path]:
        if path in seen:
            return None
        seen.add(path)
        target=manifest[path]["link"]
        path=posixpath.normpath(target if target.startswith("/") else posixpath.join(posixpath.dirname(path),target))
    return path if path in manifest and "sha256" in manifest[path] else None

def assess(rows,manifest):
    paths={r["path"]:r for r in manifest}
    native={r["path"]:r for r in rows}
    if len(native)!=len(rows) or len(paths)!=len(manifest) or not rows:
        raise ValueError("invalid native inventory")
    aliases={}
    for name in paths:
        target=resolve(name,paths)
        if target in native:
            aliases.setdefault(posixpath.basename(name),set()).add(target)
    for name,row in native.items():
        if row["soname"]:
            aliases.setdefault(row["soname"],set()).add(name)
    missing=[]
    multiple=[]
    missing_interpreters=[]
    for row in rows:
        dependencies=[]
        for name in row["needed"]:
            matches=sorted(aliases.get(name,set())) if "/" not in name else []
            status="NO_NAME_MATCH" if not matches else "MULTIPLE_NAME_MATCHES" if len(matches)>1 else "ONE_NAME_MATCH"
            entry={"needed":name,"candidate_paths":matches,"status":status}
            dependencies.append(entry)
            if not matches:
                missing.append({"file":row["path"],"needed":name})
            elif len(matches)>1:
                multiple.append({"file":row["path"],"needed":name,"candidate_paths":matches})
        row["dependency_candidates"]=dependencies
        interp=row["interpreter"]
        row["interpreter_candidate"]=resolve(interp,paths) if interp else None
        if interp and row["interpreter_candidate"] not in native:
            missing_interpreters.append({"file":row["path"],"interpreter":interp})
        row["provenance_status"]=("APK_SOURCE_PATH_MATCH_ONLY" if row["source_packages"] else
             "PYTHON_INSTALL_TREE_PATH_ONLY" if row["path"].startswith("/usr/local/") else "UNATTRIBUTED")
    return {"classification":"STATIC_ELF_DEPENDENCY_EVIDENCE_ONLY","native_count":len(rows),
            "dependency_count":sum(len(r["needed"]) for r in rows),
            "missing_name_matches":missing,"multiple_name_matches":multiple,
            "missing_interpreters":missing_interpreters,"native_files":rows,
            "path_aliases":{p:resolve(p,paths) for p in sorted(paths) if "link" in paths[p] and resolve(p,paths) in native},
            "python_tree_unattributed_count":sum(r["provenance_status"]=="PYTHON_INSTALL_TREE_PATH_ONLY" for r in rows),
            "verified_build_provenance":0,"loader_resolution":"UNVERIFIED","coverage":"UNVERIFIED",
            "source_blockers_inherited":True,"security_gate":"BLOCKED",
            "release_authorized":False,"production_admission":False}

def main(root,image,commit):
    root=Path(root)
    raw={n:(root/n).read_bytes() for n in ("component-review.json","assembled-files.json")}
    components=json.loads(raw["component-review.json"])
    manifest=json.loads(raw["assembled-files.json"])
    if components["image_id"]!=image or components["source_commit"]!=commit or components["evidence_sha256"]["assembled-files.json"]!=hashlib.sha256(raw["assembled-files.json"]).hexdigest():
        raise ValueError("component lineage mismatch")
    version=subprocess.check_output(["readelf","--version"],text=True,timeout=10).splitlines()[0]
    cid=subprocess.check_output(["docker","create",image],text=True,timeout=30).strip()
    rows=[]
    try:
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"binary"
            for item in components["native_files"]:
                name=item["path"]
                if not name.startswith("/") or str(PurePosixPath(name))!=name or ".." in PurePosixPath(name).parts:
                    raise ValueError("invalid native path")
                subprocess.run(["docker","cp",cid+":"+name,str(p)],check=True,timeout=30,capture_output=True)
                if not p.is_file() or p.is_symlink():
                    raise ValueError("unexpected native file type")
                with p.open("rb") as stream:
                    if hashlib.file_digest(stream,"sha256").hexdigest()!=item["sha256"]:
                        raise ValueError("native bytes mismatch")
                metadata=parse_readelf(subprocess.check_output(["readelf","-W","-h","-l","-d",str(p)],
                    text=True,timeout=20,stderr=subprocess.STDOUT))
                if not metadata["machine"]:
                    raise ValueError("missing ELF machine")
                rows.append({**item,**metadata})
                p.unlink()
    finally:
        subprocess.run(["docker","rm","-f",cid],check=True,timeout=30,capture_output=True)
    result=assess(rows,manifest)
    result.update(image_id=image,source_image_id=components["source_image_id"],source_commit=commit,
                  readelf_version=version,evidence_sha256={n:hashlib.sha256(v).hexdigest() for n,v in raw.items()})
    (root/"native-review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k!="native_files"},sort_keys=True))

if __name__=="__main__":
    main(*sys.argv[1:])
