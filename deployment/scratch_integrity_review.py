"""Independent exported filesystem comparison; no claim of full OCI reproducibility."""
import hashlib
import json
import sys
import tarfile
from pathlib import Path, PurePosixPath

INJECTED={"/.dockerenv","/etc/hosts","/etc/hostname","/etc/resolv.conf"}
PROVENANCE="/usr/share/quantedge-source/"
MANIFEST=PROVENANCE+"assembled-files.json"
SOURCE_APK=PROVENANCE+"source-apk-installed.txt"

def inventory(filename):
    rows={}
    with tarfile.open(filename,"r:*") as archive:
        for member in archive:
            path=PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("unsafe archive path")
            name="/"+str(path)
            if name=="/.":
                continue
            if name in rows:
                raise ValueError("duplicate archive path")
            row={"mode":member.mode,"uid":member.uid,"gid":member.gid}
            if member.isdir():
                row["kind"]="directory"
            elif member.issym():
                row.update(kind="symlink",link=member.linkname)
            elif member.isfile() or member.islnk():
                with archive.extractfile(member) as stream:
                    row.update(kind="file",sha256=hashlib.file_digest(stream,"sha256").hexdigest())
            else:
                row.update(kind="special",type=member.type.hex())
            rows[name]=row
    return rows

def identity(row):
    if not row: return None
    if row["kind"]=="file": return {"sha256":row["sha256"]}
    if row["kind"]=="symlink": return {"link":row["link"]}
    return None

def assess(source, first, repeat, manifest):
    declared={}
    for item in manifest:
        name=item["path"]
        if name in declared or not name.startswith("/") or ".." in PurePosixPath(name).parts:
            raise ValueError("invalid manifest path")
        declared[name]={k:v for k,v in item.items() if k!="path"}
        if set(declared[name]) not in ({"sha256"},{"link"}):
            raise ValueError("invalid manifest identity")
    if not declared:
        raise ValueError("empty manifest")
    mismatches=sorted(p for p,v in declared.items() if identity(first.get(p))!=v)
    unexpected=sorted(p for p,v in first.items() if p not in declared and
                      p not in INJECTED and p!=MANIFEST and v["kind"]!="directory")
    source_differences=sorted(p for p,v in declared.items()
        if identity(source.get("/lib/apk/db/installed" if p==SOURCE_APK else p))!=v)
    changes=sorted(p for p in (first.keys()|repeat.keys())-INJECTED
                   if first.get(p)!=repeat.get(p))
    status="FILESYSTEM_COMPARISON_PASSED" if not (mismatches or unexpected or source_differences or changes) else "FILESYSTEM_COMPARISON_REQUIRES_REVIEW"
    return {"classification":"SAME_SOURCE_FILESYSTEM_REBUILD_ONLY","status":status,
            "declared_paths":len(declared),"manifest_mismatches":mismatches,
            "unexpected_non_directory_paths":unexpected,"source_content_differences":source_differences,
            "repeat_filesystem_differences":changes,"excluded_runtime_injected_paths":sorted(INJECTED),
            "mtime_and_extended_attributes_compared":False,"source_blockers_inherited":True,
            "release_authorized":False,"production_admission":False}

def main(source,first,repeat,out):
    out=Path(out)
    manifest=(out/"assembled-files.json").read_bytes()
    result=assess(inventory(source),inventory(first),inventory(repeat),json.loads(manifest))
    images=json.loads((out/"rebuild-images.json").read_text())
    p,a,b=images
    result.update(source_image_id=p["Id"],first_image_id=a["Id"],repeat_image_id=b["Id"],
                  image_ids_equal=a["Id"]==b["Id"],
                  manifest_sha256=hashlib.sha256(manifest).hexdigest())
    (out/"integrity-review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))
    if result["status"]!="FILESYSTEM_COMPARISON_PASSED":
        raise SystemExit(1)

if __name__=="__main__":
    main(*sys.argv[1:])
