"""Cross-engine query of retained components. Not an installed-package SBOM."""
import argparse
from collections import Counter
import json
from pathlib import Path
from urllib.parse import urlencode
from .r7_advisory_scope_review import Evidence,PINNED,REVISION,SCRATCH,EXPECTED,require,digest
from .r10_consolidated_review import read_manifest
from .d13_component_query import VARIANTS,REBUILT,EXACT,BASE,finding_rows
from .d13_scanner_coverage import write

QUERY_MANIFEST="b6b0be65983fec55e9903e8f7c34f5b7ce6224fe6080342602bbaf4cfef9df84"
COUNTS={"raw":0,"payload":13,"all":15}

def cdx_query(artifacts,variant):
    """Only APK identities; Python binary findings remain in Grype evidence."""
    root="quantedge-query-"+variant
    osref="alpine-3.25.0"
    items=[]
    seen=set()
    for a in artifacts:
        if a["type"]!="apk": continue
        n,v=a["name"],a["version"]
        key=(n,v)
        require(key not in seen and a["metadata"]["package"]==n
                and a["metadata"]["version"]==v and a["metadata"]["architecture"]=="x86_64",
                "query package identity mismatch")
        seen.add(key)
        origin=a["metadata"]["originPackage"]
        require(bool(origin),"source origin missing")
        props={"PkgID":n+"@"+v,"PkgType":"alpine","SrcName":origin,"SrcVersion":v}
        purl="pkg:apk/alpine/"+n+"@"+v+"?"+urlencode({"arch":"x86_64","distro":"3.25.0"})
        items.append({"type":"library","bom-ref":a["id"],"name":n,"version":v,"purl":purl,
                      "properties":[{"name":"aquasecurity:trivy:"+k,"value":value}
                                    for k,value in props.items()]})
    require(len({a["bom-ref"] for a in items})==len(items),"duplicate component ref")
    require(not ({root,osref}&{a["bom-ref"] for a in items}),"component ref collision")
    return {"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
            "metadata":{"component":{"type":"application","bom-ref":root,"name":root,"version":"1",
                         "description":"Supplemental evidence query only; not an installed package inventory."}},
            "components":[{"type":"operating-system","bom-ref":osref,"name":"alpine","version":"3.25.0",
                           "properties":[{"name":"aquasecurity:trivy:Class","value":"os-pkgs"},
                                         {"name":"aquasecurity:trivy:Type","value":"alpine"}]}]+items,
            "dependencies":[{"ref":root,"dependsOn":[osref]},
                            {"ref":osref,"dependsOn":[a["bom-ref"] for a in items]}]+
                            [{"ref":a["bom-ref"],"dependsOn":[]} for a in items]}

def expected_packages(doc):
    return {(a["name"],a["version"]) for a in doc["components"] if a["type"]=="library"}

def trivy_observations(doc,report):
    expected=expected_packages(doc)
    require(report.get("SchemaVersion")==2 and type(report.get("Results")) is list,"invalid Trivy report")
    found=set()
    findings=[]
    for r in report["Results"]:
        if r.get("Class")!="os-pkgs" or r.get("Type")!="alpine":
            require(not r.get("Vulnerabilities"),"unexpected non-Alpine query finding")
            continue
        for p in r.get("Packages") or []:
            key=(p["Name"],p["Version"])
            require(key in expected,"unexpected Trivy package")
            found.add(key)
        for v in r.get("Vulnerabilities") or []:
            key=(v["PkgName"],v["InstalledVersion"])
            require(key in expected,"finding outside APK query")
            findings.append({"package":key[0],"version":key[1],"id":v["VulnerabilityID"],
                             "severity":v.get("Severity","UNKNOWN"),"fixed_version":v.get("FixedVersion",""),
                             "source":v.get("DataSource")})
    return {"requested":len(expected),"reported_packages":len(found),"missing_packages":sorted(expected-found),
            "findings":findings,"query_inventory_recognized":found==expected}

def load_query(root):
    rows=read_manifest(Evidence(root),"SHA256SUMS",QUERY_MANIFEST)
    r=json.loads(rows["supplemental-scan-review.json"])
    p=json.loads(rows["projection-evidence.json"])
    for x in (r,p):
        require(x["source_commit"]==REVISION and x["rebuilt_image_id"]==REBUILT
                and x["security_gate"]=="BLOCKED","query lineage mismatch")
    require(p["installed_package_claim"] is False and r["verified_fixes"]==r["verified_not_affected"]==r["waivers"]==0,
            "unexpected authority")
    reports={}
    for n in VARIANTS:
        raw=rows[n+".syft.json"]
        require(digest(raw)==p["query_sha256"][n],"query pin mismatch")
        q=json.loads(raw)
        actual=finding_rows(json.loads(rows[n+".grype.json"]),q)
        require(actual==r["findings"][n],"Grype result mismatch")
        reports[n]=q
    require(r["finding_counts"]=={"raw":9,"payload":10,"all":10}
            and r["raw_findings_missing_in_projection"]=={"all":[],"payload":[]},"retained Grype comparison mismatch")
    return r,p,reports

def prepare(query,out):
    r,p,queries=load_query(query)
    out=Path(out)
    for n in VARIANTS:
        d=cdx_query(queries[n]["artifacts"],n)
        require(len(expected_packages(d))==COUNTS[n],"query count mismatch")
        write(out/(n+".cdx.json"),d)

def consolidate(frozen,query,out):
    r,p,queries=load_query(query)
    out=Path(out)
    e=Evidence(frozen)
    register=e.json("open-runtime-review.json",PINNED["open-runtime-review.json"])
    require(register["source_commit"]==REVISION and register["scratch_image_id"]==SCRATCH,
            "frozen register lineage mismatch")
    originals=[x for x in register["rows"] if x["inherited_blocker"]]
    require(len(originals)==len(EXPECTED) and {(x["id"],x["package"],x["version"]) for x in originals}==EXPECTED,
            "inherited blockers changed")
    require(all(x["waived"] is False and x["disposition"]=="OPEN_UNVERIFIED" for x in originals),"unexpected clearance")
    obs={}
    for n in VARIANTS:
        d=json.loads((out/(n+".cdx.json")).read_text())
        require(d==cdx_query(queries[n]["artifacts"],n),"Trivy query changed")
        obs[n]=trivy_observations(d,json.loads((out/(n+".trivy.json")).read_text()))
    # Preserve all original review rows, not just high severity.
    review={}
    def add(k,source,value):
        row=review.setdefault(k,{"id":k[0],"package":k[1],"version":k[2],
                                "disposition":"OPEN_UNVERIFIED","waived":False,"observations":{}})
        row["observations"].setdefault(source,[]).append(value)
    for row in register["rows"]:
        add((row["id"],row["package"],row["version"]),"frozen_register",row)
    for n in VARIANTS:
        for x in r["findings"][n]:
            add((x["id"],x["name"],x["version"]),"grype_"+n,x)
        for x in obs[n]["findings"]:
            add((x["id"],x["package"],x["version"]),"trivy_"+n,x)
    result={"classification":"CROSS_ENGINE_QUERY_AND_OPEN_REVIEW_HANDOFF_ONLY",
            "source_commit":REVISION,"original_scratch_id":SCRATCH,"rebuilt_image_id":REBUILT,
            "inherited_blocking_occurrences":len(originals),"original_review_rows":len(register["rows"]),
            "review_rows":len(review),"rows":[review[k] for k in sorted(review)],
            "grype_finding_counts":r["finding_counts"],"trivy":obs,
            "independent_scanner_coverage":"UNVERIFIED","verified_build_provenance":0,
            "verified_fixes":0,"verified_not_affected":0,"waivers":0,
            "security_gate":"BLOCKED","promotion":"BLOCKED","research_admission":False,
            "production_admission":False,"release_authorized":False,"actual_api_spend":0,"real_orders":0}
    write(out/"cross-engine-review.json",result)
    print(json.dumps({k:v for k,v in result.items() if k!="rows"},sort_keys=True))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    s=sub.add_parser("prepare")
    for n in ("query","output"): s.add_argument(n,type=Path)
    s=sub.add_parser("consolidate")
    for n in ("frozen","query","output"): s.add_argument(n,type=Path)
    a=p.parse_args()
    if a.action=="prepare": prepare(a.query,a.output)
    else: consolidate(a.frozen,a.query,a.output)
