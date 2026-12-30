"""Bounded private cold-tree capture and fresh staging; no live replacement.

Only disposable fixture data. The caller is responsible for quiescence and
independent expected checkpoint/manifest pins. Owner CLI never activates a
staged tree. No secret/store bytes are part of public evidence.
"""
import argparse
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
from deployment import phase21b_boundary as b
from deployment import phase21c13_authority as a
from deployment import phase21c16_network as x

ROLES=("native","authority","floor")
LABELS=("stale","current")
MAX_FILES=8192
MAX_FILE=64*1024*1024
MAX_TOTAL=256*1024*1024
CLASS="QE21C18_PRIVATE_COLD_TREE_ONLY"
RECEIPT="QE21C18_COLD_CAPTURE_RECEIPT_ONLY"
require=b.require

def relpath(value):
    require(type(value) is str and 0<len(value)<=512 and str(PurePosixPath(value))==value
            and all(re.fullmatch(r"[A-Za-z0-9_.+=@:-]{1,200}",p) and p not in (".","..")
                    for p in value.split("/")),"unsafe cold path")
    return value

def raw_file(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<=st.st_size<=limit,"unsafe cold file")
        with os.fdopen(os.dup(fd),"rb") as f:raw=f.read(limit+1)
        after=os.fstat(fd)
        keys=("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns")
        require(len(raw)==st.st_size and all(getattr(st,k)==getattr(after,k) for k in keys),"cold file changed")
        return raw
    finally:os.close(fd)

def inventory(root):
    root=Path(root);st=root.lstat()
    require(stat.S_ISDIR(st.st_mode) and root.resolve()==root.absolute(),"cold root directory")
    entries=[];total=0
    for base,dirs,files in os.walk(root,followlinks=False):
        for name in sorted(dirs+files):
            path=Path(base)/name;rel=relpath(path.relative_to(root).as_posix());st=path.lstat()
            require(len(entries)<MAX_FILES,"cold inventory bound")
            if stat.S_ISDIR(st.st_mode):entries.append({"path":rel,"kind":"dir"})
            else:
                raw=raw_file(path,MAX_FILE);total+=len(raw);require(total<=MAX_TOTAL,"cold byte bound")
                entries.append({"path":rel,"kind":"file","size":len(raw),"sha256":b.sha(raw)})
    require(any(v["kind"]=="file" for v in entries),"empty cold tree")
    return sorted(entries,key=lambda row:row["path"])

def fsync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def clone(source,target,rows,uid=None):
    require(not target.exists() and not target.is_symlink(),"fresh staging target required")
    target.mkdir(mode=0o700)
    try:
        for row in rows:
            rel=relpath(row["path"]);src=source/rel;dst=target/rel
            if row["kind"]=="dir":
                require(stat.S_ISDIR(src.lstat().st_mode),"source directory changed")
                dst.mkdir(mode=0o700)
            else:
                raw=raw_file(src,MAX_FILE)
                require(len(raw)==row["size"] and b.sha(raw)==row["sha256"],"cold member changed")
                fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,"wb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
        require(inventory(target)==rows and inventory(source)==rows,"cold copy changed")
        if uid is not None:
            for path in [*target.rglob("*"),target]:os.chown(path,uid,uid)
        for path in sorted([p for p in target.rglob("*") if p.is_dir()]+[target],key=lambda p:len(p.parts),reverse=True):fsync_dir(path)
        fsync_dir(target.parent)
    except BaseException:
        shutil.rmtree(target);raise

def manifest(tree,role,label,network_pin,checkpoint_pin):
    require(role in ROLES and label in LABELS and a.pin(network_pin) and a.pin(checkpoint_pin),"cold binding")
    entries=inventory(tree)
    return {"classification":CLASS,"role":role,"label":label,"network_pin":network_pin,
            "checkpoint_pin":checkpoint_pin,"entries":entries}

def receipt(value):
    return {"classification":RECEIPT,"role":value["role"],"label":value["label"],
            "network_pin":value["network_pin"],"checkpoint_pin":value["checkpoint_pin"],
            "manifest_pin":a.digest(value),"tree_pin":a.digest(value["entries"]),
            "files":sum(v["kind"]=="file" for v in value["entries"]),
            "bytes":sum(v.get("size",0) for v in value["entries"])}

def capture(source,backup,role,label,network_pin,checkpoint_pin):
    require(not backup.exists() and not backup.is_symlink(),"fresh private backup required")
    value=manifest(source,role,label,network_pin,checkpoint_pin)
    backup.mkdir(mode=0o700)
    try:
        clone(source,backup/"tree",value["entries"])
        require(manifest(source,role,label,network_pin,checkpoint_pin)==value,"cold source changed")
        with (backup/"manifest.json").open("xb") as f:f.write(b.encoded(value));f.flush();os.fsync(f.fileno())
        (backup/"manifest.json").chmod(0o600);fsync_dir(backup);fsync_dir(backup.parent)
        return receipt(value)
    except BaseException:
        shutil.rmtree(backup);raise

def verify_backup(backup,role,label,network_pin,checkpoint_pin,manifest_pin):
    require(backup.is_dir() and not backup.is_symlink() and {p.name for p in backup.iterdir()}=={"tree","manifest.json"},"backup inventory")
    raw=raw_file(backup/"manifest.json",4*1024*1024)
    require(a.pin(manifest_pin) and b.sha(raw)==manifest_pin,"external cold manifest pin")
    expected=manifest(backup/"tree",role,label,network_pin,checkpoint_pin)
    require(raw==b.encoded(expected),"cold tree or checkpoint mismatch")
    return expected

def stage(backup,target,role,label,network_pin,checkpoint_pin,manifest_pin,uid=None):
    value=verify_backup(backup,role,label,network_pin,checkpoint_pin,manifest_pin)
    clone(backup/"tree",target,value["entries"],uid)
    return receipt(value)

def source_for(root,role):
    require(role in ROLES,"cold role")
    return root/("native/store" if role=="native" else "state" if role=="authority" else "custody")

def quiesced(uid):
    # Fail if another process of the same dedicated UID is visible. A local
    # administrator/reviewer must also independently confirm service stop.
    for p in Path("/proc").iterdir():
        if not p.name.isdigit() or int(p.name)==os.getpid():continue
        try:lines=(p/"status").read_text().splitlines()
        except FileNotFoundError:continue
        u=next((line.split()[1:] for line in lines if line.startswith("Uid:")),None)
        require(u is not None and str(uid) not in u,"dedicated service UID is still running")

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("capture","stage"));cli.add_argument("--root",type=Path,required=True)
    cli.add_argument("--role",choices=ROLES,required=True);cli.add_argument("--label",choices=LABELS,required=True)
    cli.add_argument("--pin",required=True);cli.add_argument("--checkpoint-pin",required=True);cli.add_argument("--manifest-pin")
    cli.add_argument("--attest",required=True);cli.add_argument("--quiesced",required=True)
    args=cli.parse_args()
    try:
        _,c,_,_,t=x.materials(args.root,args.pin)
        require(t["scope"]==x.OWNER and args.quiesced=="DISPOSABLE_SERVICE_STOPPED_AND_REVIEWED","owner cold attestation")
        x.preflight(c,t,args.role,args.attest);quiesced(x.UIDS[args.role])
        if args.role=="authority":
            require(not (args.root/"floor/pending.json").exists() and not (args.root/"floor/pending.json").is_symlink(),"pending intent blocks cold capture/stage")
        private=a.private_dir(args.root/"cold-backups")
        backup=private/args.label
        if args.action=="capture":
            require(args.manifest_pin is None,"capture does not take manifest pin")
            result=capture(source_for(args.root,args.role),backup,args.role,args.label,args.pin,args.checkpoint_pin)
        else:
            staged=a.private_dir(args.root/"cold-staging")/args.label
            result=stage(backup,staged,args.role,args.label,args.pin,args.checkpoint_pin,args.manifest_pin)
        print(b.encoded(result).decode(),end="")
    except (ValueError,KeyError,TypeError,OSError) as exc:
        print("BLOCKED: "+type(exc).__name__,file=sys.stderr);sys.exit(3)
if __name__=="__main__":main()
