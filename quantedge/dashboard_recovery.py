"""Quiesced private-dashboard fixture evidence recovery, excluding credentials.

Only fixed retained evidence and audit files. Trusted local operator, no
distributed fencing or credential recovery. Requires reviewed age executable.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from . import control_read_models as models,operational_audit as audit
from . import phase16_report as paper,fixed_paper_portfolio as allocation,paper_shutdown_recovery as shutdown
from .experiment_registry import canonical
from .intelligence_portability import publish_file

CLASS="PHASE18_QUIESCED_DASHBOARD_EVIDENCE_ONLY"
MAX_FILE=16*1024*1024
MAX_TOTAL=64*1024*1024
MANIFEST="manifest.json"
NAMES=tuple(sorted(["evidence/research.json","evidence/bundle/packet.json","audit/requests.db",
    "evidence/bundle/bound.db"]+
    ["evidence/bundle/source-"+n+".db" for n in paper.SOURCES]+
    ["evidence/bundle/allocation-"+n+".db" for n in allocation.SCENARIOS]+
    ["evidence/bundle/"+prefix+n+".db" for prefix in ("shutdown-","restored-") for n in shutdown.CASES]))

def require(ok,message):
    if not ok:raise ValueError(message)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def regular(path,limit=MAX_FILE):
    path=Path(path)
    require(path.is_file() and not path.is_symlink() and path.stat().st_size<=limit,"bounded regular file required")
    with path.open("rb") as f:raw=f.read(limit+1)
    require(0<len(raw)<=limit,"file size mismatch")
    return raw

def inventory(root):
    root=Path(root)
    for p in (root,root/"evidence",root/"evidence/bundle",root/"audit"):
        require(p.is_dir() and not p.is_symlink(),"unsafe evidence directory")
    require({p.name for p in (root/"evidence").iterdir()}=={"bundle","research.json"},"unexpected evidence inventory")
    require({p.name for p in (root/"evidence/bundle").iterdir()}==
            {Path(n).name for n in NAMES if n.startswith("evidence/bundle/")},"unexpected paper inventory")
    require({p.name for p in (root/"audit").iterdir()}=={"requests.db"},"unexpected audit inventory")
    files={n:regular(root/n) for n in NAMES}
    require(sum(map(len,files.values()))<=MAX_TOTAL,"snapshot too large")
    return files

def review(root,config,head):
    root=Path(root)
    s=models.load(root/"evidence/bundle",config["paper_pin"],root/"evidence/research.json",config["research_pin"])
    a=audit.snapshot(root/"audit/requests.db",config)
    require(a["head"]==head,"audit head mismatch")
    return {"paper_packet_sha256":s["packet_sha256"],"research_packet_sha256":s["research"]["packet_sha256"],
            "audit_head":head,"audit_events":a["total"],"production_admission":False}

def manifest(files,config,summary):
    return {"schema":1,"classification":CLASS,"identity":config,"summary":summary,
            "files":{n:{"bytes":len(raw),"sha256":sha(raw)} for n,raw in files.items()},
            "credentials_included":False,"production_admission":False}

def age(*args):
    binary=shutil.which("age")
    if not binary:raise RuntimeError("age required")
    subprocess.run([binary,*map(str,args)],check=True,timeout=120,
                   stdin=subprocess.DEVNULL,capture_output=True)

def write_tar(path,files,raw):
    with tarfile.open(path,"w",format=tarfile.USTAR_FORMAT) as tar:
        for name,data in [(MANIFEST,raw),*files.items()]:
            info=tarfile.TarInfo(name);info.mode=0o600;info.size=len(data)
            tar.addfile(info,io.BytesIO(data))

def unpack(path,root,expected,config,head):
    require(path.stat().st_size<=MAX_TOTAL+1024*1024,"package too large")
    with tarfile.open(path,"r:") as tar:
        members=iter(tar)
        first=next(members,None)
        require(first is not None and first.name==MANIFEST and first.isreg() and first.size<=65536,
                "invalid manifest member")
        raw=tar.extractfile(first).read(65537)
        require(sha(raw)==expected,"manifest pin mismatch")
        row=json.loads(raw)
        require(raw==(canonical(row)+"\n").encode() and row["identity"]==config
                and set(row["files"])==set(NAMES),"manifest identity or inventory mismatch")
        files={}
        for member in members:
            n=member.name
            require(n in NAMES and n not in files and member.isreg() and 0<member.size<=MAX_FILE,
                    "unexpected archive member")
            data=tar.extractfile(member).read(MAX_FILE+1)
            require(len(data)==member.size and row["files"][n]=={"bytes":len(data),"sha256":sha(data)},
                    "archive file mismatch")
            files[n]=data
            require(sum(map(len,files.values()))<=MAX_TOTAL,"archive size exceeded")
        require(set(files)==set(NAMES),"missing archive members")
    for n,data in files.items():
        target=root/n;target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        fd=os.open(target,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,"wb") as f:f.write(data)
    summary=review(root,config,head)
    require(canonical(row)==canonical(manifest(files,config,summary)),"recovered manifest mismatch")
    return summary

def encrypt(root,destination,config,head,recipient):
    require(type(recipient) is str and re.fullmatch(r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}",recipient),
            "classic age recipient required")
    root=Path(root);destination=Path(destination)
    require(not destination.exists() and not destination.is_symlink(),"exclusive ciphertext required")
    files=inventory(root);summary=review(root,config,head)
    require(files==inventory(root),"source changed during snapshot")
    raw=(canonical(manifest(files,config,summary))+"\n").encode()
    with TemporaryDirectory(dir=destination.parent,prefix=".qe18-encrypt-") as tmp:
        tmp=Path(tmp);package=tmp/"snapshot.tar";cipher=tmp/"snapshot.age"
        write_tar(package,files,raw)
        checked=tmp/"checked";checked.mkdir(mode=0o700)
        require(unpack(package,checked,sha(raw),config,head)==summary,"pre-encryption reconstruction mismatch")
        age("-r",recipient,"-o",cipher,package)
        encrypted=regular(cipher,MAX_TOTAL+2*1024*1024);cipher.chmod(0o600)
        publish_file(cipher,destination)
    return {"classification":CLASS,"manifest_sha256":sha(raw),"ciphertext_sha256":sha(encrypted),
            "summary":summary,"files":len(files),"credentials_included":False,"production_admission":False}

def restore(source,destination,config,head,identity,manifest_pin,cipher_pin):
    source=Path(source);destination=Path(destination);identity=Path(identity)
    require(not destination.exists() and not destination.is_symlink(),"exclusive recovery destination required")
    encrypted=regular(source,MAX_TOTAL+2*1024*1024)
    require(sha(encrypted)==cipher_pin,"ciphertext pin mismatch")
    key=regular(identity,4096)
    require(identity.stat().st_mode&0o077==0,"private age identity required")
    lines=[x.strip() for x in key.decode("ascii").splitlines() if x.strip() and not x.lstrip().startswith("#")]
    require(len(lines)==1 and re.fullmatch(r"AGE-SECRET-KEY-1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{58}",lines[0]),
            "classic private age identity required")
    with TemporaryDirectory(dir=destination.parent,prefix=".qe18-decrypt-") as tmp:
        tmp=Path(tmp);cipher=tmp/"snapshot.age";cipher.write_bytes(encrypted);cipher.chmod(0o600)
        ident=tmp/"identity.txt";ident.write_bytes(key);ident.chmod(0o600)
        package=tmp/"snapshot.tar";root=tmp/"restored";root.mkdir(mode=0o700)
        age("-d","-i",ident,"-o",package,cipher)
        summary=unpack(package,root,manifest_pin,config,head)
        # Private trusted destination parent. No replacement of existing files;
        # a failed publication may leave a partial directory, never a valid report.
        shutil.copytree(root,destination)
        require(review(destination,config,head)==summary,"published recovery mismatch")
    return {"classification":CLASS,"manifest_sha256":manifest_pin,"ciphertext_sha256":cipher_pin,
            "summary":summary,"files":len(NAMES),"credentials_included":False,"production_admission":False}

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="action",required=True)
    for action in ("encrypt","restore"):
        a=sub.add_parser(action);a.add_argument("source",type=Path);a.add_argument("destination",type=Path)
        for k in ("paper-pin","research-pin","client-pin","head"):a.add_argument("--"+k,required=True)
        if action=="encrypt":a.add_argument("--recipient",required=True)
        else:
            a.add_argument("--identity",type=Path,required=True)
            a.add_argument("--manifest-pin",required=True);a.add_argument("--cipher-pin",required=True)
    a=p.parse_args();config=audit.identity(a.paper_pin,a.research_pin,a.client_pin)
    if a.action=="encrypt":r=encrypt(a.source,a.destination,config,a.head,a.recipient)
    else:r=restore(a.source,a.destination,config,a.head,a.identity,a.manifest_pin,a.cipher_pin)
    print(canonical(r))

if __name__=="__main__":main()
