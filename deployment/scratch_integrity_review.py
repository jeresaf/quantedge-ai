"""Compare scratch image layers against source content; not full OCI reproducibility."""
import gzip
import hashlib
import io
import json
import re
import sys
import tarfile
from pathlib import Path, PurePosixPath

INJECTED=set()  # Image layers must not receive container-export exclusions.
PROVENANCE="/usr/share/quantedge-source/"
MANIFEST=PROVENANCE+"assembled-files.json"
SOURCE_APK=PROVENANCE+"source-apk-installed.txt"

def inventory(filename=None, *, fileobj=None):
    rows={}
    with tarfile.open(filename, mode="r:*", fileobj=fileobj) as archive:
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

def digest(raw):
    return "sha256:"+hashlib.sha256(raw).hexdigest()

def verify_oci_binding(read, expected_id, config_raw, layer_names, platform_id=None):
    """Bind the selected config to a trusted inspected target via verified descriptors."""
    cfg=digest(config_raw)
    def descriptor(d):
        if not re.fullmatch(r"sha256:[0-9a-f]{64}",d["digest"]):
            raise ValueError("invalid OCI digest")
        raw=read("blobs/sha256/"+d["digest"][7:])
        if digest(raw)!=d["digest"] or len(raw)!=d["size"]:
            raise ValueError("OCI descriptor digest or size mismatch")
        return raw
    index=json.loads(read("index.json"))
    targets=[]
    def walk(d, ancestry):
        if len(ancestry)>8 or d["digest"] in ancestry:
            raise ValueError("invalid OCI index nesting")
        kind=d["mediaType"]
        if "index" in kind or "manifest.list" in kind:
            nested=json.loads(descriptor(d))
            for child in nested["manifests"]:
                walk(child,ancestry+[d["digest"]])
        elif kind in ("application/vnd.oci.image.manifest.v1+json",
                      "application/vnd.docker.distribution.manifest.v2+json"):
            doc=json.loads(descriptor(d))
            if doc["config"]["digest"]!=cfg:
                return
            if descriptor(doc["config"])!=config_raw:
                raise ValueError("OCI config differs")
            if len(doc["layers"])!=len(layer_names):
                raise ValueError("OCI layer count mismatch")
            for layer,name in zip(doc["layers"],layer_names):
                if descriptor(layer)!=read(name):
                    raise ValueError("OCI layer differs from save manifest")
            targets.append(ancestry+[d["digest"]])
    for d in index["manifests"]:
        walk(d,[])
    if len(targets)!=1:
        raise ValueError("expected one OCI chain for selected image config")
    # Platform inspect is a separate trusted daemon observation, not an archive claim.
    chain=targets[0]
    if expected_id not in chain and (not platform_id or platform_id not in chain):
        raise ValueError("saved OCI target not bound to inspected image")
    return chain

def saved_image_inventory(filename, expected_id, *, platform_id=None, expected_diff_ids=None):
    """Validate config and uncompressed layer hashes before reading a scratch image."""
    rows={}
    with tarfile.open(filename,"r:*") as outer:
        def read(name):
            p=PurePosixPath(name)
            if p.is_absolute() or ".." in p.parts:
                raise ValueError("unsafe saved image member")
            try:
                member=outer.getmember(name)
            except KeyError as exc:
                raise ValueError("missing saved image member: "+name) from exc
            if not member.isfile():
                raise ValueError("saved image member is not a regular file: "+name)
            with outer.extractfile(member) as stream:
                return stream.read()
        manifest=json.loads(read("manifest.json"))
        if len(manifest)!=1:
            raise ValueError("expected a single saved image")
        entry=manifest[0]
        config_raw=read(entry["Config"])
        print(json.dumps({"classification":"SAVED_IMAGE_IDENTITY_DIAGNOSTIC",
                          "inspected_id":expected_id,"platform_id":platform_id,
                          "saved_config_digest":digest(config_raw),
                          "saved_index_present":"index.json" in outer.getnames()},sort_keys=True))
        if digest(config_raw)!=expected_id and digest(config_raw)!=platform_id:
            verify_oci_binding(read,expected_id,config_raw,entry["Layers"],platform_id)
        config=json.loads(config_raw)
        diffs=config["rootfs"]["diff_ids"]
        if expected_diff_ids is not None and diffs!=expected_diff_ids:
            raise ValueError("saved image diff IDs differ from inspected rootfs")
        if not diffs or len(diffs)!=len(entry["Layers"]):
            raise ValueError("saved image layer count mismatch")
        for name,expected_layer_digest in zip(entry["Layers"],diffs):
            raw=read(name)
            if raw.startswith(b"\x1f\x8b"):
                raw=gzip.decompress(raw)
            if digest(raw)!=expected_layer_digest:
                raise ValueError("saved image layer digest mismatch")
            for path,row in inventory(fileobj=io.BytesIO(raw)).items():
                if PurePosixPath(path).name.startswith(".wh."):
                    raise ValueError("unexpected scratch whiteout")
                if path in rows and (row["kind"]!="directory" or rows[path]["kind"]!="directory"):
                    raise ValueError("unexpected overlapping scratch layer paths")
                rows[path]=row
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
    images=json.loads((out/"rebuild-images.json").read_text())
    p,a,b=images
    platform_a,platform_b=json.loads((out/"rebuild-platform-images.json").read_text())
    def read_candidate(path, inspected, selected):
        if selected["Os"]!="linux" or selected["Architecture"]!="amd64":
            raise ValueError("unexpected selected platform")
        if inspected["RootFS"]["Layers"]!=selected["RootFS"]["Layers"]:
            raise ValueError("platform inspection rootfs mismatch")
        return saved_image_inventory(path,inspected["Id"],platform_id=selected["Id"],
                                     expected_diff_ids=selected["RootFS"]["Layers"])
    result=assess(inventory(source),read_candidate(first,a,platform_a),
                  read_candidate(repeat,b,platform_b),json.loads(manifest))
    result["scratch_inventory_method"]="DIGEST_VERIFIED_SAVED_IMAGE_LAYERS"
    result["selected_platform_image_ids"]=[platform_a["Id"],platform_b["Id"]]
    result.update(source_image_id=p["Id"],first_image_id=a["Id"],repeat_image_id=b["Id"],
                  image_ids_equal=a["Id"]==b["Id"],
                  manifest_sha256=hashlib.sha256(manifest).hexdigest())
    (out/"integrity-review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))
    if result["status"]!="FILESYSTEM_COMPARISON_PASSED":
        raise SystemExit(1)

if __name__=="__main__":
    main(*sys.argv[1:])
