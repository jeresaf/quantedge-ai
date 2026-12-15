"""Frozen package payload scope comparison. Never grants a vulnerability disposition."""
import argparse
import io
import json
from pathlib import Path, PurePosixPath
import tarfile
from .r7_advisory_scope_review import Evidence, PINNED, REVISION, SCRATCH, digest, inventory_paths, require, review as r7_review
from .r10_consolidated_review import read_manifest
from .d13_package_payload_review import SOURCE_SHA, SOURCE_KEY

MANIFEST="d9a7256a6acee79bfc8138af76b285ab683320d3390a7373f856fd0324ea3a85"
PACKAGES=("busybox-1.38.0-r9","busybox-binsh-1.38.0-r9","ssl_client-1.38.0-r9","sqlite-libs-3.54.1-r0")
MAX_BYTES=32*1024*1024

def payload(raw):
    require(len(raw)<=MAX_BYTES,"archive bound exceeded")
    result={}
    total=0
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:gz",ignore_zeros=True) as archive:
        for count,m in enumerate(archive,1):
            require(count<=10000 and 0<=m.size<=MAX_BYTES,"package inventory bound exceeded")
            total+=m.size
            require(total<=MAX_BYTES,"expanded package bound exceeded")
            p=PurePosixPath(m.name)
            require(not p.is_absolute() and str(p)==m.name and ".." not in p.parts
                    and m.name!=".","invalid package path")
            if m.isdir() or (len(p.parts)==1 and m.name.startswith(".")):
                continue
            path="/"+m.name
            require(path not in result,"duplicate package path")
            if m.isfile():
                with archive.extractfile(m) as stream:
                    b=stream.read(MAX_BYTES+1)
                require(len(b)==m.size,"truncated package file")
                result[path]={"kind":"regular","sha256":digest(b)}
            elif m.issym():
                result[path]={"kind":"symlink","link":m.linkname}
            else:
                raise ValueError("unsupported package payload member")
    return result

def compare(rows,files):
    hashes={}
    for r in files:
        if "sha256" in r:
            hashes.setdefault(r["sha256"],[]).append(r["path"])
    index={r["path"]:r for r in files}
    require(len(index)==len(files),"duplicate frozen path")
    out=[]
    for p,r in sorted(rows.items()):
        target=index.get(p)
        matches=sorted(hashes.get(r.get("sha256"),[])) if r["kind"]=="regular" else []
        out.append({"package_path":p,**r,"same_path_present":target is not None,
                    "identical_regular_bytes_at_any_path":matches,
                    "same_path_same_symlink":r["kind"]=="symlink" and target is not None
                       and target.get("link")==r["link"]})
    return out

def validate_signature_status(text):
    rows=[l.split() for l in text.splitlines() if l.startswith("[GNUPG:] ")]
    require(not any(len(r)>1 and r[1] in {"BADSIG","ERRSIG","EXPSIG","EXPKEYSIG","REVKEYSIG","NO_PUBKEY"}
                    for r in rows),"unacceptable source signature status")
    valid=[r for r in rows if len(r)>=12 and r[1]=="VALIDSIG"]
    require(len(valid)==1 and SOURCE_KEY in (valid[0][2],valid[0][-1]),"source signer mismatch")
    return {"status":"SOURCE_SIGNATURE_VALID_UNDER_RECIPE_PINNED_KEY",
            "signer_fingerprint":valid[0][2],"declared_key_fingerprint":SOURCE_KEY,
            "source_sha256":SOURCE_SHA,"independent_signer_trust":"UNVERIFIED",
            "binary_build_authentication":"UNVERIFIED"}

def run(frozen_root,package_root,source_root,output):
    frozen=Evidence(frozen_root)
    scope=r7_review(frozen_root)
    summary=frozen.json("qualification-summary.json",PINNED["qualification-summary.json"])
    components=json.loads(frozen.links(summary)["scratch/component-review.json"])
    linked=frozen.links(components,"scratch/")
    manifest=json.loads(linked["assembled-files.json"])
    files=json.loads(linked["file-inventory.json"])
    inventory_paths(manifest,files)
    require(len(manifest)==2319,"frozen inventory count mismatch")
    evidence=Evidence(package_root)
    rows=read_manifest(evidence,"SHA256SUMS",MANIFEST)
    prior=json.loads(rows["package-payload-review.json"])
    require(prior["source_commit"]==REVISION and prior["security_gate"]=="BLOCKED"
            and prior["verified_fixes"]==prior["verified_not_affected"]==prior["waivers"]==0,
            "payload evidence scope mismatch")
    reports={}
    for n in PACKAGES:
        name,version=n.rsplit("-",2)[0],"-".join(n.rsplit("-",2)[1:])
        spec=name+"="+version
        raw=rows["packages/"+n+".apk"]
        package=prior["packages"][spec]
        require(package["status"]=="VERIFIED_USING_BASE_APK_TRUST_STORE_ONLY"
                and digest(raw)==package["archive_sha256"],"package archive mismatch")
        reports[n]=compare(payload(raw),files["files"])
    source=Path(source_root)
    require(digest((source/"Python-3.13.18.tar.xz").read_bytes())==SOURCE_SHA,
            "source digest mismatch")
    signature=validate_signature_status((source/"gpg-status.txt").read_text())
    result={"classification":"FROZEN_PACKAGE_PAYLOAD_SCOPE_AND_SIGNED_SOURCE_ONLY",
            "source_commit":REVISION,"scratch_image_id":SCRATCH,"file_inventory_count":len(manifest),
            "package_payloads":reports,
            "package_regular_byte_matches":{n:sum(bool(r["identical_regular_bytes_at_any_path"]) for r in v)
                 for n,v in reports.items()},
            "package_exact_symlink_matches":{n:sum(r["same_path_same_symlink"] for r in v) for n,v in reports.items()},
            "source_signature":signature,
            "advisory_rows":scope["findings"],"verified_fixes":0,"verified_not_affected":0,"waivers":0,
            "verified_build_provenance":0,"independent_scanner_coverage":"UNVERIFIED",
            "security_gate":"BLOCKED","promotion":"BLOCKED","production_admission":False,
            "research_admission":False,"release_authorized":False,"real_orders":0}
    with Path(output).open("x") as stream:
        json.dump(result,stream,sort_keys=True,indent=2)
        stream.write("\n")
    print(json.dumps({k:v for k,v in result.items() if k not in ("package_payloads","advisory_rows")},sort_keys=True))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("frozen","packages","source","output"):
        p.add_argument(name,type=Path)
    a=p.parse_args()
    run(a.frozen,a.packages,a.source,a.output)
