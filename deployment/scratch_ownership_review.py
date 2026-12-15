"""Map assembled paths to source APK file records; not an installed SBOM."""
import hashlib
import json
import sys
from pathlib import Path, PurePosixPath

def source_owners(raw):
    owners={}
    for block in raw.split("\n\n"):
        package=None
        directory=None
        for line in block.splitlines():
            if line.startswith("P:"):
                package=line[2:]
            elif line.startswith("F:"):
                directory=line[2:]
            elif line.startswith("R:"):
                if not package or directory is None:
                    raise ValueError("file without source package or directory")
                path=PurePosixPath("/") / directory / line[2:]
                if ".." in path.parts:
                    raise ValueError("invalid source path")
                owners.setdefault(str(path),set()).add(package)
    if not owners:
        raise ValueError("no source file records")
    return owners

def assess(raw, manifest):
    owners=source_owners(raw)
    paths=set()
    by_package={}
    unowned=[]
    ambiguous=[]
    for item in manifest:
        path=item["path"]
        if not path.startswith("/") or ".." in PurePosixPath(path).parts or path in paths:
            raise ValueError("invalid or duplicate manifest path")
        paths.add(path)
        matches=owners.get(path,set())
        if not matches:
            unowned.append(path)
        elif len(matches)>1:
            ambiguous.append({"path":path,"packages":sorted(matches)})
        for package in matches:
            by_package.setdefault(package,[]).append(path)
    if not paths:
        raise ValueError("empty manifest")
    source_packages={line[2:] for line in raw.splitlines() if line.startswith("P:")}
    return {"classification":"SOURCE_PATH_OWNERSHIP_ONLY","assembled_path_count":len(paths),
            "unowned_path_count":len(unowned),"unowned_paths":sorted(unowned),
            "ambiguous_paths":ambiguous,"matched_paths_by_package":by_package,
            "source_packages_without_path_matches":sorted(source_packages-by_package.keys()),
            "source_blockers_inherited":True,"coverage":"UNVERIFIED","release_authorized":False,
            "production_admission":False}

def main(root):
    p=Path(root)
    raw=(p/"source-apk-installed.txt").read_bytes()
    manifest=(p/"assembled-files.json").read_bytes()
    result=assess(raw.decode(),json.loads(manifest))
    result.update(source_inventory_sha256=hashlib.sha256(raw).hexdigest(),
                  assembled_manifest_sha256=hashlib.sha256(manifest).hexdigest())
    (p/"ownership-review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k not in ("unowned_paths","matched_paths_by_package","ambiguous_paths")},sort_keys=True))

if __name__=="__main__":
    main(sys.argv[1])
