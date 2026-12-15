"""Assemble a trial filesystem with retained source package provenance."""
import hashlib
import json
import os
import shutil
from pathlib import Path

TK_EXTENSION="/usr/local/lib/python3.13/lib-dynload/_tkinter.cpython-313-x86_64-linux-musl.so"

def prune_unavailable_tk(root):
    """Omit only the known headless-incompatible native extension."""
    path=root/TK_EXTENSION.lstrip("/")
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected exact Tk extension in source assembly")
    with path.open("rb") as f:
        if f.read(4)!=b"\x7fELF":
            raise ValueError("unexpected Tk extension format")
    path.unlink()

def assemble(root):
    def copy(src):
        p=Path(src)
        dest=root/src.lstrip("/")
        dest.parent.mkdir(parents=True,exist_ok=True)
        if p.is_dir() and not p.is_symlink():
            shutil.copytree(p,dest,symlinks=True,dirs_exist_ok=True)
        else:
            shutil.copy2(p,dest,follow_symlinks=False)
    for src in ("/usr/local","/usr/lib","/usr/bin/openssl","/etc/ssl",
                "/etc/passwd","/etc/group","/app","/etc/os-release"):
        copy(src)
    for p in Path("/lib").glob("*.so*"):
        copy(str(p))
    # Alpine's CA bundle may link into /usr/share.
    for src in ("/usr/share/ca-certificates","/usr/share/zoneinfo"):
        if Path(src).exists():
            copy(src)
    prune_unavailable_tk(root)
    for src in ("tmp","state","bin","dev","proc","sys"):
        (root/src).mkdir(parents=True,exist_ok=True)
    (root/"tmp").chmod(0o1777)
    os.chown(root/"state",10001,10001)
    provenance=root/"usr/share/quantedge-source"
    provenance.mkdir(parents=True,exist_ok=True)
    # Source metadata is preserved verbatim; it is not represented as installed packages.
    shutil.copyfile("/lib/apk/db/installed",provenance/"source-apk-installed.txt")
    manifest=[]
    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            manifest.append({"path":"/"+str(p.relative_to(root)),"link":os.readlink(p)})
        elif p.is_file():
            with p.open("rb") as stream:
                digest=hashlib.file_digest(stream,"sha256").hexdigest()
            manifest.append({"path":"/"+str(p.relative_to(root)),"sha256":digest})
    (provenance/"assembled-files.json").write_text(json.dumps(manifest,sort_keys=True)+"\n")

if __name__=="__main__":
    assemble(Path("/rootfs"))
