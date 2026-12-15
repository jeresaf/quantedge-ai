"""Check normalized image payload equality without claiming independent build provenance."""
import hashlib
import json
import sys
import tarfile
from pathlib import Path
from deployment.scratch_integrity_review import saved_image_inventory, digest

def config_identity(path):
    with tarfile.open(path,"r:*") as tar:
        entries=json.load(tar.extractfile("manifest.json"))
        if len(entries)!=1:
            raise ValueError("expected one image")
        raw=tar.extractfile(entries[0]["Config"]).read()
        config=json.loads(raw)
    return digest(raw),config

def compare(original, first, second, a, b):
    differences=sorted(p for p in original.keys()|first.keys() if original.get(p)!=first.get(p))
    repeat=sorted(p for p in first.keys()|second.keys() if first.get(p)!=second.get(p))
    equal=a==b
    status="PAYLOAD_REPRODUCIBLE" if equal and not differences and not repeat else "PAYLOAD_REPRODUCIBILITY_UNVERIFIED"
    return {"classification":"SAME_SOURCE_DETERMINISTIC_EXPERIMENT","status":status,
            "config_digests_equal":equal,"original_filesystem_differences":differences,
            "repeat_filesystem_differences":repeat,"build_attestations_compared":False,
            "independent_source_builds":False,"source_blockers_inherited":True,
            "release_authorized":False,"production_admission":False}

def main(original,a,b,out,parent):
    out=Path(out)
    inspected=json.loads((out/"original-inspect.json").read_text())[0]
    selected=json.loads((out/"original-platform-inspect.json").read_text())[0]
    source=saved_image_inventory(original,inspected["Id"],platform_id=selected["Id"],
                                 expected_diff_ids=selected["RootFS"]["Layers"])
    aid,acfg=config_identity(a)
    bid,bcfg=config_identity(b)
    first=saved_image_inventory(a,aid)
    second=saved_image_inventory(b,bid)
    r=compare(source,first,second,aid,bid)
    r.update(source_image_id=parent,config_digest_a=aid,config_digest_b=bid,
             diff_ids_a=acfg["rootfs"]["diff_ids"],diff_ids_b=bcfg["rootfs"]["diff_ids"],
             archive_sha256_a=hashlib.sha256(Path(a).read_bytes()).hexdigest(),
             archive_sha256_b=hashlib.sha256(Path(b).read_bytes()).hexdigest(),
             source_date_epoch=int((out/"source-date-epoch.txt").read_text()))
    (out/"result.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(json.dumps(r,sort_keys=True))

if __name__=="__main__":
    main(*sys.argv[1:])
