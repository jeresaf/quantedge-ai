"""Build supplemental vulnerability query inventories; never assert installed packages."""
import argparse
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
from .r7_advisory_scope_review import Evidence,PINNED,REVISION,SCRATCH,ALPINE,require,digest
from .r8_native_provenance_review import review as native_review
from .r10_consolidated_review import read_manifest
from .d13_scanner_coverage import PAYLOAD_MANIFEST,coverage,write

COVERAGE_MANIFEST="460b61c65d262317b668b642a3f281e65a24b4a29614e24d7566021a9f865ae5"
REBUILT="sha256:8463ff1b9325c55ff39c6dd395198f971af2a130835192e50afc0b81bfa7f3d3"
HISTORICAL={("libapk","3.0.11-r0"),("libffi","3.8.2-r1")}
EXACT="EXACT_APK_PAYLOAD_BYTE_MATCH"
BASE="UPSTREAM_BASE_BYTE_MATCH_SOURCE_PATH_ONLY"
STATUS="VERIFIED_USING_BASE_APK_TRUST_STORE_ONLY"
VARIANTS=("raw","payload","all")

def authority(row):
    require(row["source_commit"]==REVISION and row["security_gate"]=="BLOCKED"
            and row["production_admission"] is False and row["release_authorized"] is False
            and row["verified_fixes"]==row["verified_not_affected"]==row["waivers"]==0,
            "evidence scope mismatch")

def group_native(native,base,payload):
    origins={r["path"]:r for r in base["native_files"]}
    require(len(origins)==len(base["native_files"])==len(native),"base identity inventory mismatch")
    matches={(r["path"],r["package"]):r for r in payload["payload_rows"]}
    require(len(matches)==len(payload["payload_rows"]),"duplicate payload evidence")
    groups={}
    used=set()
    for r in native:
        p=r["path"]
        b=origins[p]
        require(b["frozen_sha256"]==r["sha256"] and b["source_package_hints"]==r["source_packages"],
                "base-native identity mismatch")
        for owner in r["source_packages"]:
            key=(owner["name"],owner["version"])
            spec="=".join(key)
            k=(p,spec)
            v=matches[k]
            require(v["frozen_sha256"]==r["sha256"],"payload-native digest mismatch")
            if v["status"]==EXACT:
                require(v["payload_sha256"]==r["sha256"] and payload["packages"][spec]["status"]==STATUS
                        and payload["packages"][spec]["elf"][p]==r["sha256"],"payload identity mismatch")
                kind=EXACT
            else:
                require(key in HISTORICAL and v["status"]=="PAYLOAD_UNAVAILABLE"
                        and v["payload_sha256"] is None and payload["packages"][spec]["status"]=="UNAVAILABLE_OR_UNVERIFIED"
                        and b["status"]=="EXACT_UPSTREAM_BASE_BYTE_MATCH"
                        and b["base_sha256"]==r["sha256"],"unsupported historical package hypothesis")
                kind=BASE
            used.add(k)
            groups.setdefault(key,[]).append({"path":p,"sha256":r["sha256"],"evidence":kind,
                                             "origin":owner["origin"]})
    require(used==set(matches),"extra payload identity")
    return groups

def projections(raw,source,groups):
    require(raw["distro"]==source["distro"] and raw["distro"]["id"]=="alpine","distro mismatch")
    sources={}
    for a in source["artifacts"]:
        if a["type"]!="apk": continue
        key=(a["name"],a["version"])
        require(key not in sources,"duplicate source package")
        sources[key]=a
    exact=deepcopy(raw)
    all_candidates=deepcopy(raw)
    ids={a["id"] for a in raw["artifacts"]}
    require(len(ids)==len(raw["artifacts"]) and not any(a["type"]=="apk" for a in raw["artifacts"]),
            "unexpected raw APK catalog")
    evidence=[]
    for key,files in sorted(groups.items()):
        require(bool(files),"package without native evidence")
        src=sources[key]
        meta=src["metadata"]
        require(meta["package"]==key[0] and meta["version"]==key[1]
                and meta["architecture"]=="x86_64" and all(r["origin"]==meta["originPackage"] for r in files),
                "source metadata mismatch")
        paths={r["path"] for r in files}
        require(len(paths)==len(files) and paths<={r["path"] for r in meta["files"]},
                "source package paths mismatch")
        level=EXACT if all(r["evidence"]==EXACT for r in files) else BASE
        require(all(r["evidence"]==level for r in files),"mixed package evidence requires review")
        # Preserve source matcher identity (including origin and PURL), but
        # only retain actual native locations. Do not add APK databases,
        # dependencies, installed-size claims, or source-image relationships.
        ident=digest(("quantedge-evidence-query:"+key[0]+"="+key[1]).encode())[:16]
        require(ident not in ids,"artifact identity collision")
        ids.add(ident)
        a={k:deepcopy(src[k]) for k in ("name","version","type","language","cpes","purl","metadataType")}
        a.update(id=ident,foundBy="quantedge-evidence-derived-query-only",licenses=[],
                 locations=[{"path":p,"accessPath":p,"annotations":{"evidence":"primary"}} for p in sorted(paths)],
                 metadata={k:meta[k] for k in ("package","originPackage","version","architecture","url")})
        a["metadata"]["files"]=[{"path":p} for p in sorted(paths)]
        all_candidates["artifacts"].append(a)
        if level==EXACT: exact["artifacts"].append(deepcopy(a))
        evidence.append({"artifact_id":ident,"name":key[0],"version":key[1],"source_artifact_id":src["id"],
                         "purl":src["purl"],"evidence_level":level,"native_files":files,
                         "installed_package_claim":False,"authenticated_build_provenance":False})
    return exact,all_candidates,evidence

def reconcile_coverage(retained,recomputed):
    """Compare the exact serialized JSON values, not Python container types."""
    # coverage() uses tuple identities in sorted package sets. JSON stores
    # them as arrays; normalize the recomputed report through the same
    # serialization boundary before comparing every field.
    canonical=json.loads(json.dumps(recomputed,sort_keys=True,allow_nan=False))
    require(canonical["file_digest_counts"]=={"SCANNER_DIGEST_MATCH":102}
            and canonical["expected_native_apk_identities"]==15,
            "frozen scanner count mismatch")
    mismatches=sorted(k for k,v in canonical.items() if k not in retained
                      or json.dumps(retained[k],sort_keys=True,allow_nan=False)
                         !=json.dumps(v,sort_keys=True,allow_nan=False))
    require(not mismatches,"scanner coverage mismatch: "+", ".join(mismatches))

def prepare(frozen,payload_root,coverage_root,out):
    e=Evidence(frozen)
    summary=e.json("qualification-summary.json",PINNED["qualification-summary.json"])
    combined=json.loads(e.links(summary)["alpine/combined-security.json"])
    secondary=json.loads(e.links(combined,"alpine/")["secondary-review.json"])
    source=json.loads(e.links(secondary,"alpine/")["syft.json"])
    native=native_review(frozen)["native_files"]
    rows=read_manifest(Evidence(payload_root),"SHA256SUMS",PAYLOAD_MANIFEST)
    base=json.loads(rows["base-native-attribution.json"])
    payload=json.loads(rows["package-payload-review.json"])
    authority(base);authority(payload)
    rows=read_manifest(Evidence(coverage_root),"SHA256SUMS",COVERAGE_MANIFEST)
    binding=json.loads(rows["content-binding.json"])
    old=json.loads(rows["scanner-coverage.json"])
    authority(old)
    require(binding["source_commit"]==REVISION and binding["original_scratch_id"]==SCRATCH
            and binding["rebuilt_image_id"]==old["rebuilt_image_id"]==REBUILT
            and binding["declared_content_equivalent"] is True and binding["native_byte_equivalent"] is True
            and binding["declared_paths"]==2319 and binding["native_count"]==102
            and not any(binding[k] for k in ("manifest_differences","native_differences","unexpected_non_directory_paths")),
            "frozen rebuild content mismatch")
    raw=json.loads(rows["syft-all-files.json"])
    scan=coverage(native,raw,json.loads(rows["trivy.json"]),json.loads(rows["grype.json"]),
                  {a:r["path"] for r in native for a in r["aliases"]})
    reconcile_coverage(old,scan)
    groups=group_native(native,base,payload)
    require(len(groups)==15 and sum(map(len,groups.values()))==21,"native package inventory mismatch")
    exact,all_candidates,evidence=projections(raw,source,groups)
    require(Counter(r["evidence_level"] for r in evidence)=={EXACT:13,BASE:2}
            and {(r["name"],r["version"]) for r in evidence if r["evidence_level"]==BASE}==HISTORICAL,
            "package evidence classification mismatch")
    out=Path(out)
    # Raw retained scanner data is byte-for-byte unchanged.
    (out/"raw.syft.json").write_bytes(rows["syft-all-files.json"])
    write(out/"payload.syft.json",exact)
    write(out/"all.syft.json",all_candidates)
    write(out/"projection-evidence.json",{"classification":"SUPPLEMENTAL_QUERY_IDENTITIES_ONLY",
          "source_commit":REVISION,"original_scratch_id":SCRATCH,"rebuilt_image_id":REBUILT,
          "package_rows":evidence,"installed_package_claim":False,"security_gate":"BLOCKED",
          "source_inventory_sha256":digest(json.dumps(source,sort_keys=True).encode()),
          "query_sha256":{n:digest((out/(n+".syft.json")).read_bytes()) for n in VARIANTS}})

def finding_rows(scan,query):
    allowed={(a["name"],a["version"],a["type"]) for a in query["artifacts"]}
    rows=[]
    for m in scan["matches"]:
        a,v=m["artifact"],m["vulnerability"]
        key=(a["name"],a["version"],a["type"])
        require(key in allowed,"finding outside input inventory")
        rows.append({"name":key[0],"version":key[1],"type":key[2],"id":v["id"],
                     "severity":v.get("severity","Unknown"),"namespace":v.get("namespace"),
                     "fix":v.get("fix")})
    return rows

def reconcile(out):
    out=Path(out)
    evidence=json.loads((out/"projection-evidence.json").read_text())
    require(evidence["source_commit"]==REVISION and evidence["security_gate"]=="BLOCKED"
            and evidence["installed_package_claim"] is False,"projection scope mismatch")
    findings={}
    for n in VARIANTS:
        raw=(out/(n+".syft.json")).read_bytes()
        require(digest(raw)==evidence["query_sha256"][n],"query digest mismatch")
        findings[n]=finding_rows(json.loads((out/(n+".grype.json")).read_text()),json.loads(raw))
    key=lambda r:(r["name"],r["version"],r["type"],r["id"])
    rawkeys={key(r) for r in findings["raw"]}
    # All variants share a DB; an absent raw finding is a discrepancy,
    # not permission to remove it from the review register.
    result={"classification":"SAME_DATABASE_SUPPLEMENTAL_VULNERABILITY_QUERY_ONLY",
            "source_commit":REVISION,"rebuilt_image_id":REBUILT,
            "query_package_counts":{"raw":0,"payload":13,"all":15},
            "findings":findings,"finding_counts":{n:len(v) for n,v in findings.items()},
            "added_findings":{n:[r for r in findings[n] if key(r) not in rawkeys] for n in ("payload","all")},
            "raw_findings_missing_in_projection":{n:sorted(rawkeys-{key(r) for r in findings[n]}) for n in ("payload","all")},
            "independent_scanner_coverage":"UNVERIFIED","verified_build_provenance":0,
            "verified_fixes":0,"verified_not_affected":0,"waivers":0,"security_gate":"BLOCKED",
            "production_admission":False,"release_authorized":False,"research_admission":False,
            "promotion":"BLOCKED","real_orders":0,"actual_api_spend":0}
    write(out/"supplemental-scan-review.json",result)
    print(json.dumps({k:v for k,v in result.items() if k!="findings"},sort_keys=True))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    s=sub.add_parser("prepare")
    for name in ("frozen","payload","coverage","output"): s.add_argument(name,type=Path)
    s=sub.add_parser("reconcile");s.add_argument("output",type=Path)
    a=p.parse_args()
    if a.action=="prepare": prepare(a.frozen,a.payload,a.coverage,a.output)
    else: reconcile(a.output)
