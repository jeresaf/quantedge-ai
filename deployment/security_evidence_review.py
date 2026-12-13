"""Bind scanner and tracker evidence; no waiver, admission or release decision."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
from quantedge.experiment_registry import digest
from deployment.vulnerability_gate import assess,triage
from deployment.debian_review import source_map

MAX_BYTES=128*1024*1024

def read(root,name):
    p=Path(root)/name
    if p.is_symlink() or not p.is_file() or not 0<p.stat().st_size<=MAX_BYTES:
        raise ValueError("bounded evidence required: "+name)
    with p.open("rb") as f:raw=f.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES:raise ValueError("evidence size limit")
    return raw

def review(runtime,tracker,expected_commit):
    if not re.fullmatch("[0-9a-f]{40}",expected_commit):
        raise ValueError("exact expected commit required")
    raw=read(runtime,"vulnerabilities.json");scan=json.loads(raw)
    build=json.loads(read(runtime,"build-evidence.json"))
    image=build["image_id"]
    if build["source_commit"]!=expected_commit or not re.fullmatch("sha256:[0-9a-f]{64}",image):
        raise ValueError("build identity mismatch")
    binding={"source_commit":expected_commit,"image_id":image,"scan_sha256":sha256(raw).hexdigest()}
    decision=dict(assess(scan),**binding)
    details=dict(triage(scan),**binding)
    if json.loads(read(runtime,"security-decision.json"))!=decision:
        raise ValueError("scanner decision mismatch")
    triage_raw=read(runtime,"vulnerability-triage.json")
    if json.loads(triage_raw)!=details or read(tracker,"vulnerability-triage.json")!=triage_raw:
        raise ValueError("triage mismatch")
    source_raw=read(runtime,"source-packages.tsv")
    if read(tracker,"source-packages.tsv")!=source_raw:
        raise ValueError("source package inventory mismatch")
    sources=source_map(source_raw.decode())
    cross=json.loads(read(tracker,"debian-review.json"))
    if (cross["classification"]!="DEBIAN_TRACKER_CROSSCHECK_ONLY" or
        any(cross[k]!=v for k,v in binding.items()) or
        cross["triage_sha256"]!=sha256(triage_raw).hexdigest() or
        cross["source_packages_sha256"]!=sha256(source_raw).hexdigest() or
        not re.fullmatch("[0-9a-f]{64}",cross["tracker_sha256"]) or
        type(cross["waivers"]) is not int or cross["waivers"]!=0 or
        cross["release_authorized"] is not False or cross["production_admission"] is not False):
        raise ValueError("tracker binding or authority mismatch")
    expected=Counter()
    for g in details["affected_package_groups"]:
        if g["class"]!="os-pkgs" or g["package"] not in sources:
            raise ValueError("unsupported package scope")
        binary,source,version=sources[g["package"]]
        if binary!=g["installed_version"]:raise ValueError("source version mismatch")
        for f in g["findings"]:
            expected[(g["package"],binary,source,version,f["id"],f["severity"],f["fixed_version"])]+=1
    observed=Counter();advisories=set();statuses=Counter()
    allowed={"TRACKER_COVERAGE_MISSING","TRACKER_REPORTS_INSTALLED_FIXED","TRACKER_REPORTS_NEWER_FIX",
             "TRACKER_RESOLVED_WITHOUT_FIXED_VERSION","TRACKER_STATUS_REQUIRES_REVIEW"}
    for row in cross["rows"]:
        observed[tuple(row[k] for k in ("binary_package","binary_version","source_package","source_version","id",
                                      "scanner_severity","scanner_fixed_version"))]+=1
        advisories.add((row["source_package"],row["id"]))
        if row["assessment"] not in allowed:raise ValueError("unknown tracker assessment")
        statuses[row["assessment"]]+=1
    if (observed!=expected or cross["blocking_occurrences"]!=details["blocking_occurrences"] or
        cross["distinct_source_advisories"]!=len(advisories) or cross["assessment_counts"]!=dict(statuses)):
        raise ValueError("tracker occurrence reconciliation mismatch")
    result={"classification":"BOUND_SECURITY_EVIDENCE_REVIEW_ONLY",**binding,
            "counts":decision["counts"],"blocking_occurrences":details["blocking_occurrences"],
            "with_reported_fix":details["with_reported_fix"],"distinct_source_advisories":len(advisories),
            "tracker_assessments":dict(statuses),"tracker_sha256":cross["tracker_sha256"],
            "source_authenticity":"REQUIRES_INDEPENDENT_ATTESTATION",
            "tracker_assessment_recomputed":False,"waivers":0,"security_gate":decision["security_gate"],
            "release_authorized":False,"production_admission":False,"new_attempts_authorized":0}
    return dict(result,sha256=digest(result))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("runtime",type=Path);p.add_argument("tracker",type=Path)
    p.add_argument("--commit",required=True)
    a=p.parse_args()
    print(json.dumps(review(a.runtime,a.tracker,a.commit),sort_keys=True))
if __name__=="__main__":main()
