"""Encrypt existing verified offline snapshots using age X25519 recipients.

No key generation, operational failover or automatic deletion of plaintext.
Trusted local filesystem and operator-supplied independent manifest digest.
"""
from hashlib import sha256
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
import json
import os
import re
import shutil
import subprocess
import tarfile
from . import archive_backup, research_backup
from .research_backup import MANIFEST, MAX_FILE, MAX_FILES, MAX_TOTAL, _record, _destination

MAX_PACKAGE = 600*1024*1024
RESEARCH = "TERMINAL_SYNTHETIC_SNAPSHOT_ONLY"
ARCHIVE = archive_backup.CLASSIFICATION

def _age():
    binary = shutil.which("age")
    if not binary:
        raise RuntimeError("age executable required")
    return binary

def _manifest(root, expected):
    path=root/MANIFEST
    record=_record(path)
    with path.open("rb") as f:
        raw=f.read(MAX_FILE+1)
    if len(raw)>MAX_FILE or record["sha256"]!=expected or sha256(raw).hexdigest()!=expected:
        raise ValueError("snapshot manifest digest mismatch")
    body=json.loads(raw)
    if body.get("schema")!=1 or body.get("production_admission") is not False:
        raise ValueError("invalid snapshot manifest")
    kind=body.get("classification")
    if kind==RESEARCH:
        names=research_backup._members(root)
    elif kind==ARCHIVE:
        names=archive_backup.inventory(root)
    else:
        raise ValueError("unsupported snapshot classification")
    if names!=sorted(body["files"]) or len(names)>MAX_FILES:
        raise ValueError("snapshot inventory mismatch")
    records={name:_record(root/name) for name in names}
    if records!=body["files"] or sum(r["bytes"] for r in records.values())>MAX_TOTAL:
        raise ValueError("snapshot file mismatch or size limit")
    return raw,body,names

def _publish(source,dest):
    # Hard link is atomic and cannot replace an existing destination.
    os.link(source,dest)

def encrypt(source,destination,*,recipient,expected_sha256):
    root=Path(source)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("unsafe snapshot root")
    if not isinstance(recipient,str) or not re.fullmatch(r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}",recipient):
        raise ValueError("native age public recipient required")
    dest=_destination(root,destination)
    raw,body,names=_manifest(root,expected_sha256)
    with TemporaryDirectory(dir=dest.parent,prefix=".encrypt-") as tmp:
        tmp=Path(tmp)
        package=tmp/"snapshot.tar"
        encrypted=tmp/"snapshot.age"
        with tarfile.open(package,"w",format=tarfile.USTAR_FORMAT) as tar:
            for name in [MANIFEST]+names:
                p=root/name
                info=tarfile.TarInfo(name)
                info.size=len(raw) if name==MANIFEST else body["files"][name]["bytes"]
                info.mode=0o600
                with p.open("rb") as f:
                    tar.addfile(info,f)
        if package.stat().st_size>MAX_PACKAGE:
            raise ValueError("snapshot package too large")
        # Recheck source and packaged bytes before encryption.
        _manifest(root,expected_sha256)
        checked=tmp/"checked"
        checked.mkdir(mode=0o700)
        _unpack(package,checked,expected_sha256)
        subprocess.run([_age(),"-r",recipient,"-o",str(encrypted),str(package)],
                       check=True,timeout=180,stdin=subprocess.DEVNULL,capture_output=True)
        if encrypted.stat().st_size>MAX_PACKAGE:
            raise ValueError("encrypted snapshot too large")
        encrypted.chmod(0o600)
        _publish(encrypted,dest)
    return {"classification":body["classification"],"manifest_sha256":expected_sha256,
            "production_admission":False}

def _unpack(package,root,expected):
    # No extractall: reject path traversal, links, special files, duplicates,
    # extra members, and any size outside the original snapshot limits.
    if package.stat().st_size>MAX_PACKAGE:
        raise ValueError("snapshot package too large")
    with tarfile.open(package,"r:") as tar:
        first=tar.next()
        if first is None or first.name!=MANIFEST or not first.isreg() or first.size>MAX_FILE:
            raise ValueError("missing package manifest")
        with tar.extractfile(first) as f:
            raw=f.read(MAX_FILE+1)
        if sha256(raw).hexdigest()!=expected:
            raise ValueError("package manifest digest mismatch")
        body=json.loads(raw)
        if body.get("classification") not in (RESEARCH,ARCHIVE) or body.get("schema")!=1 or body.get("production_admission") is not False:
            raise ValueError("invalid package manifest")
        records=body["files"]
        if type(records) is not dict or len(records)>MAX_FILES or sum(r["bytes"] for r in records.values())>MAX_TOTAL:
            raise ValueError("package inventory limit")
        (root/MANIFEST).write_bytes(raw)
        (root/MANIFEST).chmod(0o600)
        seen=set()
        while (member:=tar.next()) is not None:
            name=member.name
            path=PurePosixPath(name)
            if (name not in records or name in seen or name==MANIFEST or not member.isreg()
                or path.is_absolute() or len(path.parts)>2 or any(p in ("..",".") for p in path.parts)
                or str(path)!=name or not re.fullmatch(r"(?:[a-z0-9-]+/)?[A-Za-z0-9._-]+",name)
                or not 0<=member.size<=MAX_FILE or member.size!=records[name]["bytes"]):
                raise ValueError("unsafe package member")
            dest=root/name
            dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            with tar.extractfile(member) as src,dest.open("xb") as out:
                shutil.copyfileobj(src,out,65536)
            dest.chmod(0o600)
            if _record(dest)!=records[name]:
                raise ValueError("package member digest mismatch")
            seen.add(name)
        if seen!=set(records):
            raise ValueError("missing package members")
    return _manifest(root,expected)[1]

def restore(source,destination,*,identity,expected_sha256,policy=None):
    source=Path(source)
    identity=Path(identity)
    if source.is_symlink() or not source.is_file() or source.stat().st_size>MAX_PACKAGE:
        raise ValueError("unsafe encrypted package")
    if identity.is_symlink() or not identity.is_file() or identity.stat().st_mode & 0o077:
        raise ValueError("private age identity must be a restricted regular file")
    with identity.open("rb") as f:
        key_data=f.read(4097)
    if len(key_data)>4096:
        raise ValueError("oversized age identity")
    lines=[line.strip() for line in key_data.decode("ascii").splitlines()
           if line.strip() and not line.lstrip().startswith("#")]
    if len(lines)!=1 or not re.fullmatch(r"AGE-SECRET-KEY-1[023456789ACDEFGHJKLMNPQRSTUVWXYZ]{58}",lines[0]):
        raise ValueError("native age X25519 identity required")
    dest=_destination(source,destination)
    with TemporaryDirectory(dir=dest.parent,prefix=".decrypt-") as tmp:
        tmp=Path(tmp)
        key=tmp/"identity.txt"
        key.write_bytes(key_data)
        key.chmod(0o600)
        package=tmp/"snapshot.tar"
        root=tmp/"snapshot"
        root.mkdir(mode=0o700)
        subprocess.run([_age(),"-d","-i",str(key),"-o",str(package),str(source.resolve())],
                       check=True,timeout=180,stdin=subprocess.DEVNULL,capture_output=True)
        body=_unpack(package,root,expected_sha256)
        if body["classification"]==ARCHIVE:
            return archive_backup.restore(root,dest,expected_sha256=expected_sha256)
        return research_backup.restore(root,dest,policy,expected_sha256=expected_sha256)
