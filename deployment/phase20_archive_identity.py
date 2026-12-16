"""Verify a single docker-save image against the local build and scanner identities.

No extraction to disk or runtime execution. Local and archive config IDs may
differ; all ordered uncompressed layer hashes and runtime config must match.
This is a local engineering witness, not signed upstream provenance.
"""
import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path,PurePosixPath
import re
import tarfile
from quantedge.experiment_registry import canonical,digest
from quantedge.phase20_register import require

CLASS="PHASE20_ARCHIVE_IDENTITY_WITNESS_ONLY"
MAX_ARCHIVE=1024**3
MAX_METADATA=1024**2
def sha(raw):return "sha256:"+hashlib.sha256(raw).hexdigest()
def is_digest(v):return type(v) is str and re.fullmatch("sha256:[0-9a-f]{64}",v) is not None
def stream_hash(f,limit):
    h=hashlib.sha256();total=0
    while chunk:=f.read(1024*1024):
        total+=len(chunk);require(total<=limit,"stream size exceeded");h.update(chunk)
    return "sha256:"+h.hexdigest(),total
def config_identity(inspect,config_raw,build_id):
    require(type(inspect) is list and len(inspect)==1 and is_digest(build_id),"single local image required")
    i=inspect[0];c=json.loads(config_raw)
    layers=c["rootfs"]["diff_ids"]
    require(i["Id"]==build_id and c["rootfs"]["type"]==i["RootFS"]["Type"]=="layers"
            and type(layers) is list and 0<len(layers)<=128 and all(is_digest(x) for x in layers)
            and layers==i["RootFS"]["Layers"],"local/archive rootfs mismatch")
    require(c["config"]==i["Config"] and c["architecture"]==i["Architecture"]=="amd64"
            and c["os"]==i["Os"]=="linux" and c["created"]==i["Created"],"local/archive runtime config mismatch")
    return {"local_image_id":build_id,"archive_config_id":sha(config_raw),"ordered_diff_ids":layers,
            "runtime_config_sha256":digest(c["config"]),"architecture":c["architecture"],"os":c["os"]}

def witness(archive,inspect,build_id):
    archive=Path(archive)
    require(archive.is_file() and not archive.is_symlink() and 0<archive.stat().st_size<=MAX_ARCHIVE,"bounded archive required")
    with archive.open("rb") as f:archive_sha,_=stream_hash(f,MAX_ARCHIVE)
    with tarfile.open(archive,"r:") as t:
        members={}
        for m in t:
            p=PurePosixPath(m.name)
            require(len(members)<4096 and not p.is_absolute() and ".." not in p.parts
                    and m.name not in members,"unsafe archive inventory")
            members[m.name]=m
        def member(name):
            require(type(name) is str and name in members and members[name].isreg(),"missing regular archive member")
            return members[name]
        def small(name):
            m=member(name);require(0<m.size<=MAX_METADATA,"archive metadata size exceeded")
            with t.extractfile(m) as f:return f.read()
        manifest=json.loads(small("manifest.json"))
        require(type(manifest) is list and len(manifest)==1,"single archive image required")
        row=manifest[0];config=small(row["Config"])
        result=config_identity(inspect,config,build_id)
        paths=row["Layers"]
        require(type(paths) is list and len(paths)==len(result["ordered_diff_ids"]),"layer inventory mismatch")
        total=0
        for name,expected in zip(paths,result["ordered_diff_ids"],strict=True):
            m=member(name)
            with t.extractfile(m) as f:
                magic=f.read(2);f.seek(0)
                if magic==b"\x1f\x8b":
                    with gzip.GzipFile(fileobj=f) as uncompressed:actual,n=stream_hash(uncompressed,MAX_ARCHIVE-total)
                else:actual,n=stream_hash(f,MAX_ARCHIVE-total)
            total+=n;require(actual==expected,"archive layer content mismatch")
    with archive.open("rb") as f:require(stream_hash(f,MAX_ARCHIVE)[0]==archive_sha,"archive changed during verification")
    body={"classification":CLASS,"archive_sha256":archive_sha[7:],"layer_bytes_verified":total,
          "layers_verified":len(result["ordered_diff_ids"]),**result,"production_admission":False}
    return dict(body,sha256=digest(body))

def bind(report,inspect,build_id,archive,trivy,syft,grype):
    require(report["sha256"]==digest({k:v for k,v in report.items() if k!="sha256"})
            and report["classification"]==CLASS and report["archive_sha256"]==archive
            and report["production_admission"] is False,"archive witness mismatch")
    s=syft["source"]["metadata"];g=grype["source"]["target"]
    raw=base64.b64decode(s["config"],validate=True)
    require(0<len(raw)<=MAX_METADATA and g["config"]==s["config"],"scanner config mismatch")
    actual=config_identity(inspect,raw,build_id)
    require(all(report.get(k)==v for k,v in actual.items()) and
            report["layers_verified"]==len(actual["ordered_diff_ids"]) and
            type(report["layer_bytes_verified"]) is int and 0<report["layer_bytes_verified"]<=MAX_ARCHIVE,
            "archive witness identity mismatch")
    require(trivy["Metadata"]["ImageID"]==s["imageID"]==g["imageID"]==actual["archive_config_id"]
            and trivy["Metadata"]["DiffIDs"]==actual["ordered_diff_ids"]
            and s["manifestDigest"]==g["manifestDigest"]
            and s["layers"]==g["layers"],"scanner archive identity mismatch")
    return actual

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("archive",type=Path)
    p.add_argument("--inspect",type=Path,required=True);p.add_argument("--image",required=True)
    p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    r=witness(a.archive,json.loads(a.inspect.read_bytes()),a.image)
    with a.output.open("x") as f:f.write(canonical(r)+"\n")
    print(canonical(r))
if __name__=="__main__":main()
