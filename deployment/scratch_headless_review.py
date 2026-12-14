"""Evidence for omission of one unavailable GUI extension; no security waiver."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from deployment.assemble_scratch_runtime import TK_EXTENSION

def assess(manifest,native,source_sha,absent):
    if any(r["path"]==TK_EXTENSION for r in manifest) or any(r["path"]==TK_EXTENSION for r in native["native_files"]):
        raise ValueError("excluded Tk extension still present")
    if absent is not True:
        raise ValueError("Tk native extension discoverable")
    if native["missing_name_matches"] or native["multiple_name_matches"] or native["missing_interpreters"]:
        raise ValueError("static dependency candidate gaps remain")
    return {"classification":"HEADLESS_NATIVE_EXTENSION_OMISSION_ONLY","status":"PASS",
            "omitted_path":TK_EXTENSION,"omitted_source_sha256":source_sha,
            "native_count":native["native_count"],"dependency_count":native["dependency_count"],
            "missing_name_matches":0,"missing_interpreters":0,"multiple_name_matches":0,
            "python_tk_wrappers_removed":False,"loader_resolution":"UNVERIFIED",
            "source_blockers_inherited":True,"security_gate":"BLOCKED",
            "release_authorized":False,"production_admission":False}

def main(root,parent,image,commit):
    p=Path(root)
    names=("assembled-files.json","native-review.json")
    raw={n:(p/n).read_bytes() for n in names}
    manifest,native=[json.loads(raw[n]) for n in names]
    if native["image_id"]!=image or native["source_image_id"]!=parent or native["source_commit"]!=commit:
        raise ValueError("native lineage mismatch")
    cid=subprocess.check_output(["docker","create","--network","none",parent],text=True,timeout=30).strip()
    try:
        with TemporaryDirectory() as tmp:
            file=Path(tmp)/"omitted-extension"
            subprocess.run(["docker","cp",cid+":"+TK_EXTENSION,str(file)],check=True,timeout=30,capture_output=True)
            if file.is_symlink() or not file.is_file():
                raise ValueError("unexpected source extension file")
            with file.open("rb") as f:
                if f.read(4)!=b"\x7fELF":
                    raise ValueError("expected ELF source extension")
                f.seek(0)
                source_sha=hashlib.file_digest(f,"sha256").hexdigest()
    finally:
        subprocess.run(["docker","rm",cid],check=True,timeout=30,capture_output=True)
    probe=subprocess.check_output(["docker","run","--rm","--network","none","--read-only",
        "--cap-drop","ALL","--security-opt","no-new-privileges","--user","10001:10001",
        "--pids-limit","64","--memory","256m","--cpus","1","--entrypoint","python",image,"-c",
        "import importlib.util,json,os; print(json.dumps(importlib.util.find_spec('_tkinter') is None and not os.path.lexists("+repr(TK_EXTENSION)+")))"],text=True,timeout=30)
    r=assess(manifest,native,source_sha,json.loads(probe))
    r.update(image_id=image,source_image_id=parent,source_commit=commit,
             evidence_sha256={n:hashlib.sha256(v).hexdigest() for n,v in raw.items()})
    (p/"headless-review.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(json.dumps(r,sort_keys=True))

if __name__=="__main__":
    main(*sys.argv[1:])
