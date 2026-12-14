"""Read assembled runtime files without executing or importing them."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys

MANIFEST=Path("/usr/share/quantedge-source/assembled-files.json")

def inventory(root,manifest):
    rows=[]
    seen=set()
    for entry in manifest:
        name=entry["path"]
        path=PurePosixPath(name)
        if not path.is_absolute() or ".." in path.parts or str(path)!=name or name in seen:
            raise ValueError("invalid manifest path")
        seen.add(name)
        target=root/name.lstrip("/")
        mode=target.lstat().st_mode
        row={"path":name,"mode":stat.S_IMODE(mode)}
        if stat.S_ISLNK(mode):
            link=os.readlink(target)
            if set(entry)!={"path","link"} or link!=entry["link"]:
                raise ValueError("symlink differs from manifest: "+name)
            row.update(kind="symlink",link=link)
        elif stat.S_ISREG(mode):
            with target.open("rb") as f:
                magic=f.read(4)
                f.seek(0)
                h=hashlib.file_digest(f,"sha256").hexdigest()
            if set(entry)!={"path","sha256"} or h!=entry["sha256"]:
                raise ValueError("file differs from manifest: "+name)
            row.update(kind="elf" if magic==b"\x7fELF" else "regular",
                       sha256=h,bytes=target.stat().st_size)
        else:
            raise ValueError("unexpected file type: "+name)
        rows.append(row)
    if not rows:
        raise ValueError("empty inventory")
    return rows

def main():
    raw=MANIFEST.read_bytes()
    print(json.dumps({"classification":"ASSEMBLED_FILE_INVENTORY_ONLY",
                      "manifest_sha256":hashlib.sha256(raw).hexdigest(),
                      "python_runtime_version":sys.version.split()[0],
                      "files":inventory(Path("/"),json.loads(raw))},sort_keys=True))

if __name__=="__main__":
    main()
