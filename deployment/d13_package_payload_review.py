"""Reconcile verified package archives and ELF payloads, without granting admission."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
from .r7_advisory_scope_review import require

COMMIT="fe8f639a49fc86ff2976eabe836322d4c6ccc360"
SOURCE_SHA="abb0102e6d4ae027509bcb82327d9dd85515b44a3ba8ad538cfc5e9847029f68"
SOURCE_KEY="7169605F62C751356D054A26A821E680E5FA6305"
STATUS="VERIFIED_USING_BASE_APK_TRUST_STORE_ONLY"

def sha(path):
    require(path.is_file() and not path.is_symlink(),"unsafe evidence file")
    with path.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()

def parse_status(text,specs):
    rows={}
    for line in text.splitlines():
        spec,status=line.split("\t")
        require(spec in specs and spec not in rows and status in (STATUS,"UNAVAILABLE_OR_UNVERIFIED"),
                "invalid acquisition status")
        rows[spec]=status
    require(set(rows)==set(specs),"incomplete acquisition inventory")
    return rows

def recipe_review(provenance,recipe):
    s=provenance["linux/amd64"]["SLSA"]
    uri="https://github.com/docker-library/python.git#"+COMMIT
    require(s["invocation"]["environment"]["platform"]=="linux/amd64"
            and s["invocation"]["configSource"]["uri"]==uri+":3.13/alpine3.25"
            and s["invocation"]["configSource"]["entryPoint"]=="Dockerfile"
            and any(m.get("uri")==uri and m.get("digest",{}).get("sha1")==COMMIT
                    for m in s["materials"]),"unexpected source recipe lineage")
    if recipe is None:
        return {"status":"SOURCE_RECIPE_UNAVAILABLE","authenticated":False}
    for line in ("ENV PYTHON_VERSION 3.13.18","ENV PYTHON_SHA256 "+SOURCE_SHA,"ENV GPG_KEY "+SOURCE_KEY):
        require(line in recipe.splitlines(),"unexpected source recipe identity")
    return {"status":"RECIPE_METADATA_RECONCILED_NOT_AUTHENTICATED","recipe_commit":COMMIT,
            "python_version":"3.13.18","declared_source_sha256":SOURCE_SHA,
            "declared_release_key":SOURCE_KEY,"authenticated":False}

def compare_payloads(rows,packages):
    out=[]
    for r in rows:
        for p in r["source_package_hints"]:
            spec=p["name"]+"="+p["version"]
            require(spec in packages,"missing package status")
            package=packages[spec]
            elf=package["elf"]
            observed=elf.get(r["path"]) if elf is not None else None
            status=("PAYLOAD_UNAVAILABLE" if elf is None else "PAYLOAD_PATH_MISSING" if observed is None
                    else "EXACT_APK_PAYLOAD_BYTE_MATCH" if observed==r["frozen_sha256"] else "PAYLOAD_BYTES_DIFFER")
            out.append({"path":r["path"],"package":spec,"frozen_sha256":r["frozen_sha256"],
                        "payload_sha256":observed,"status":status})
    return out

def review(root):
    root=Path(root)
    native=json.loads((root/"base-native-attribution.json").read_text())
    specs=native["package_specs"]
    require(len(specs)==len(set(specs)) and all(re.fullmatch(r"[A-Za-z0-9_+.-]+=[A-Za-z0-9_+.:~-]+",s)
            and not s.startswith("-") for s in specs),"invalid package specs")
    statuses=parse_status((root/"package-acquisition.tsv").read_text(),specs)
    packages={}
    for spec,status in sorted(statuses.items()):
        name,version=spec.split("=",1)
        p=root/"packages"/(name+"-"+version+".apk")
        elf=p.with_suffix(".apk.elf.json")
        row={"status":status,"archive_sha256":None,"elf":None}
        if status==STATUS:
            row["archive_sha256"]=sha(p)
            if elf.exists():
                data=json.loads(elf.read_text())
                require(type(data) is dict and all(k.startswith("/") and str(PurePosixPath(k))==k
                        and ".." not in PurePosixPath(k).parts and re.fullmatch("[0-9a-f]{64}",v)
                        for k,v in data.items()),"invalid ELF payload inventory")
                row["elf"]=data
        else:
            require(not p.exists() and not elf.exists(),"unverified package unexpectedly retained")
        packages[spec]=row
    rows=compare_payloads(native["native_files"],packages)
    recipe=root/"upstream-python.Dockerfile"
    recipe_result=recipe_review(json.loads((root/"base-provenance.json").read_text()),
                               recipe.read_text() if recipe.exists() else None)
    result={"classification":"APK_PAYLOAD_AND_SOURCE_RECIPE_COMPARISON_ONLY",
            "source_commit":native["source_commit"],"package_status_counts":dict(Counter(statuses.values())),
            "payload_counts":dict(Counter(r["status"] for r in rows)),"payload_rows":rows,
            "packages":packages,"source_recipe":recipe_result,"verified_fixes":0,
            "verified_build_provenance":0,"verified_not_affected":0,"waivers":0,
            "security_gate":"BLOCKED","production_admission":False,"research_admission":False,
            "release_authorized":False,"promotion":"BLOCKED","real_orders":0}
    (root/"package-payload-review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k not in ("payload_rows","packages")},sort_keys=True))
    return result

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("root",type=Path)
    review(p.parse_args().root)
