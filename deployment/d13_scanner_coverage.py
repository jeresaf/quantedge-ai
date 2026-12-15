"""Measure file-digest and component catalog coverage against frozen native identities."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
from .r7_advisory_scope_review import Evidence,PINNED,REVISION,SCRATCH,require,digest,inventory_paths
from .r8_native_provenance_review import review as native_review,sbom_locations
from .scratch_integrity_review import saved_image_inventory,identity,MANIFEST
from .r10_consolidated_review import read_manifest

PAYLOAD_MANIFEST="d9a7256a6acee79bfc8138af76b285ab683320d3390a7373f856fd0324ea3a85"
OPENSSL_APK="40819d892e70710bf458c42c9d53acefd942c2a1dd72bd413cd9a328c0599c03"
SOURCE_MANIFEST="f6bd29171f0ea30e499234e4baf48cc50ab8ca159e8a008754d8dbe8dbb7829a"
SCOPE_SHA="c6152d998697d57004cc946857d7e5875ea0b14bc0bd00c4fc168f492d8fcacf"

def prepare(payload,source,output):
    e=Evidence(payload)
    rows=read_manifest(e,"SHA256SUMS",PAYLOAD_MANIFEST)
    apk=rows["packages/openssl-3.5.10-r0.apk"]
    require(digest(apk)==OPENSSL_APK,"OpenSSL archive pin mismatch")
    report=json.loads(rows["package-payload-review.json"])
    require(report["source_commit"]==REVISION and report["security_gate"]=="BLOCKED"
            and report["packages"]["openssl=3.5.10-r0"]["archive_sha256"]==OPENSSL_APK
            and report["packages"]["openssl=3.5.10-r0"]["status"]=="VERIFIED_USING_BASE_APK_TRUST_STORE_ONLY",
            "OpenSSL package evidence mismatch")
    e=Evidence(source)
    # Source tar exceeds the small-file Evidence limit on some releases;
    # verify only the pinned scope and signature report here. Original workflow
    # separately verified the complete source artifact.
    require(digest((e.root/"SHA256SUMS").read_bytes())==SOURCE_MANIFEST,"source manifest mismatch")
    scope=e.json("scope-review.json",SCOPE_SHA)
    require(scope["source_commit"]==REVISION and scope["scratch_image_id"]==SCRATCH
            and scope["source_signature"]["status"]=="SOURCE_SIGNATURE_VALID_UNDER_RECIPE_PINNED_KEY"
            and scope["security_gate"]=="BLOCKED","source scope mismatch")
    with Path(output).open("xb") as stream:
        stream.write(apk)

def frozen_files(root):
    e=Evidence(root)
    summary=e.json("qualification-summary.json",PINNED["qualification-summary.json"])
    comp=json.loads(e.links(summary)["scratch/component-review.json"])
    linked=e.links(comp,"scratch/")
    manifest=json.loads(linked["assembled-files.json"])
    inventory=json.loads(linked["file-inventory.json"])
    inventory_paths(manifest,inventory)
    native=native_review(root)
    require(len(manifest)==2319 and len(native["native_files"])==102,"frozen inventory mismatch")
    return manifest,inventory,native

def bind_inventory(manifest,inventory,rebuilt):
    declared={r["path"]:{k:v for k,v in r.items() if k!="path"} for r in manifest}
    require(len(declared)==len(manifest),"duplicate manifest path")
    native={r["path"]:r["sha256"] for r in inventory["files"] if r["kind"]=="elf"}
    require(bool(native),"missing native inventory")
    differences=sorted(p for p,v in declared.items() if identity(rebuilt.get(p))!=v)
    extras=sorted(p for p,r in rebuilt.items()
                  if p not in declared and p!=MANIFEST and r["kind"]!="directory")
    native_differences=sorted(set(differences)&set(native))
    return {"declared_paths":len(declared),"native_count":len(native),
            "native_differences":native_differences,"unexpected_non_directory_paths":extras,
            "manifest_differences":differences,"native_byte_equivalent":not native_differences and not extras,
            "declared_content_equivalent":not differences and not extras,
            "full_image_identity_equivalent":False}

def load_saved(archive,inspection,platform):
    full=json.loads(Path(inspection).read_text())
    selected=json.loads(Path(platform).read_text())
    require(len(full)==len(selected)==1,"single image inspection required")
    f,p=full[0],selected[0]
    require(p["Os"]=="linux" and p["Architecture"]=="amd64"
            and f["RootFS"]["Layers"]==p["RootFS"]["Layers"]
            and p["Config"]["User"]=="10001:10001","candidate inspection mismatch")
    for x in (f["Id"],p["Id"]):
        require(bool(re.fullmatch("sha256:[0-9a-f]{64}",x)),"invalid image ID")
    return f,p,saved_image_inventory(archive,f["Id"],platform_id=p["Id"],
                                   expected_diff_ids=p["RootFS"]["Layers"])

def write(path,value):
    with Path(path).open("x") as f:
        json.dump(value,f,sort_keys=True,indent=2);f.write("\n")

def bind(root,archive,out):
    manifest,inventory,native=frozen_files(root)
    out=Path(out)
    f,p,rebuilt=load_saved(archive,out/"image-inspect.json",out/"image-platform.json")
    result=bind_inventory(manifest,inventory,rebuilt)
    result.update(classification="REBUILT_FROZEN_NATIVE_CONTENT_BINDING_ONLY",source_commit=REVISION,
                  original_scratch_id=SCRATCH,rebuilt_image_id=f["Id"],rebuilt_platform_id=p["Id"],
                  security_gate="BLOCKED",production_admission=False,release_authorized=False)
    # Actual image ID equality is a separate observation, never inferred from content.
    result["full_image_identity_equivalent"]=f["Id"]==SCRATCH
    write(out/"content-binding.json",result)
    print(json.dumps(result,sort_keys=True))
    require(result["native_byte_equivalent"],"native bytes or unexpected filesystem paths differ")
    return result

def syft_file_index(sbom):
    index={}
    require(type(sbom.get("files")) is list,"Syft file inventory missing")
    for row in sbom["files"]:
        path=row.get("location",{}).get("path")
        if not isinstance(path,str) or not path.startswith("/"):
            continue
        hashes={d["value"] for d in row.get("digests") or [] if d.get("algorithm","").lower()=="sha256"}
        require(all(re.fullmatch("[0-9a-f]{64}",h) for h in hashes),"invalid scanner file digest")
        index.setdefault(path,[]).append({"id":row["id"],"hashes":sorted(hashes)})
    return index

def coverage(native,sbom,trivy,grype,aliases=None):
    index=syft_file_index(sbom)
    require(type(sbom["artifacts"]) is list and trivy.get("SchemaVersion")==2
            and type(trivy.get("Results")) is list and type(grype.get("matches")) is list,
            "scanner inventory missing")
    paths={r["path"] for r in native}
    require(len(paths)==len(native) and bool(paths),"invalid native inventory")
    hints=sbom_locations(sbom,paths,aliases or {})
    syft_apk={(a["name"],a["version"]) for a in sbom["artifacts"] if a.get("type")=="apk"}
    trivy_apk={(p["Name"],p["Version"]) for r in trivy["Results"]
               if r.get("Class")=="os-pkgs" and r.get("Type")=="alpine"
               for p in r.get("Packages") or []}
    results=[]
    for r in native:
        p=r["path"]
        candidates=index.get(p,[])
        hashes={h for c in candidates for h in c["hashes"]}
        status=("SCANNER_DIGEST_MATCH" if hashes=={r["sha256"]} else
                "SCANNER_DIGEST_CONFLICT" if hashes else "SCANNER_DIGEST_MISSING")
        owners=[(a["name"],a["version"]) for a in r["source_packages"]]
        results.append({"path":p,"sha256":r["sha256"],"file_digest_status":status,
                        "scanner_file_rows":candidates,"package_location_hints":hints[p],
                        "source_package_identities":[{"name":a,"version":b,
                             "syft_catalog_present":(a,b) in syft_apk,
                             "trivy_catalog_present":(a,b) in trivy_apk} for a,b in owners],
                        "component_vulnerability_coverage":"UNVERIFIED"})
    expected={(a["name"],a["version"]) for r in native for a in r["source_packages"]}
    return {"native_files":results,"native_count":len(results),
            "file_digest_counts":dict(Counter(r["file_digest_status"] for r in results)),
            "native_paths_with_package_location_hints":sum(bool(r["package_location_hints"]) for r in results),
            "expected_native_apk_identities":len(expected),
            "expected_native_apk_missing_from_syft":sorted(expected-syft_apk),
            "expected_native_apk_missing_from_trivy":sorted(expected-trivy_apk),
            "trivy_vulnerability_count":sum(len(r.get("Vulnerabilities") or []) for r in trivy["Results"]),
            "grype_match_count":len(grype["matches"])}

def review(root,archive,out):
    out=Path(out)
    manifest,inventory,native=frozen_files(root)
    f,p,rebuilt=load_saved(archive,out/"image-inspect.json",out/"image-platform.json")
    binding=bind_inventory(manifest,inventory,rebuilt)
    retained=json.loads((out/"content-binding.json").read_text())
    require(binding["native_byte_equivalent"] and retained["rebuilt_image_id"]==f["Id"]
            and all(retained[k]==v for k,v in binding.items() if k!="full_image_identity_equivalent"),
            "candidate binding changed")
    result=coverage(native["native_files"],json.loads((out/"syft-all-files.json").read_text()),
                    json.loads((out/"trivy.json").read_text()),json.loads((out/"grype.json").read_text()),
                    {a:r["path"] for r in native["native_files"] for a in r["aliases"]})
    result.update(classification="REBUILT_NATIVE_SCANNER_COVERAGE_MEASUREMENT_ONLY",
                  source_commit=REVISION,rebuilt_image_id=f["Id"],original_scratch_id=SCRATCH,
                  native_byte_equivalent=True,declared_content_equivalent=binding["declared_content_equivalent"],
                  independent_scanner_coverage="UNVERIFIED",verified_build_provenance=0,
                  verified_fixes=0,verified_not_affected=0,waivers=0,security_gate="BLOCKED",
                  promotion="BLOCKED",production_admission=False,research_admission=False,
                  release_authorized=False,real_orders=0,actual_api_spend=0)
    write(out/"scanner-coverage.json",result)
    print(json.dumps({k:v for k,v in result.items() if k!="native_files"},sort_keys=True))

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    p=sub.add_parser("prepare")
    for n in ("payload","source","output"): p.add_argument(n,type=Path)
    for action in ("bind","review"):
        p=sub.add_parser(action)
        for n in ("frozen","archive","output"): p.add_argument(n,type=Path)
    a=parser.parse_args()
    if a.action=="prepare": prepare(a.payload,a.source,a.output)
    elif a.action=="bind": bind(a.frozen,a.archive,a.output)
    else: review(a.frozen,a.archive,a.output)
