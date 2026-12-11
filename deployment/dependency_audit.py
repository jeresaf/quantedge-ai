"""Evidence-only audit of separately installed acquisition and custody dependencies."""
import argparse
from email.parser import BytesParser
from hashlib import sha256
import json
from pathlib import Path
import re
from zipfile import ZipFile

EXPECTED={"websockets":"16.0","duckdb":"1.4.5","pytz":"2025.2"}
BLOCKING={"HIGH","CRITICAL","UNKNOWN"}

def wheel_lock(directory):
    records={}
    for path in sorted(Path(directory).glob("*.whl")):
        if path.is_symlink() or not path.is_file() or path.stat().st_size>128*1024*1024:
            raise ValueError("unsafe wheel")
        with ZipFile(path) as z:
            names=[n for n in z.namelist() if n.endswith(".dist-info/METADATA")]
            if len(names)!=1 or z.getinfo(names[0]).file_size>1024*1024:
                raise ValueError("invalid wheel metadata")
            meta=BytesParser().parsebytes(z.read(names[0]))
        name=meta["Name"].lower().replace("_","-")
        version=meta["Version"]
        if name in records or EXPECTED.get(name)!=version:
            raise ValueError("unexpected wheel identity")
        h=sha256()
        with path.open("rb") as stream:
            for block in iter(lambda:stream.read(65536),b""):
                h.update(block)
        records[name]={"version":version,"filename":path.name,"sha256":h.hexdigest()}
    if set(records)!=set(EXPECTED):
        raise ValueError("missing wheel")
    return records

def assess(report,expected):
    if not isinstance(report,dict) or report.get("SchemaVersion")!=2 or not isinstance(report.get("Results"),list):
        raise ValueError("invalid scan report")
    observed={}
    findings=[]
    for result in report["Results"]:
        for pkg in result.get("Packages") or []:
            name=pkg.get("Name","")
            if "/" not in name:
                name=name.lower().replace("_","-")
            version=pkg.get("Version","")
            if name=="golang.org/x/crypto" and isinstance(version,str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",version):
                version="v"+version
            observed.setdefault(name,set()).add(version)
        for v in result.get("Vulnerabilities") or []:
            severity=v.get("Severity","UNKNOWN")
            if severity not in ("LOW","MEDIUM","HIGH","CRITICAL","UNKNOWN"):
                severity="UNKNOWN"
            findings.append({"target":result.get("Target"),"package":v["PkgName"],
                             "id":v["VulnerabilityID"],"severity":severity,
                             "fixed_version":v.get("FixedVersion") or None})
    missing={name:version for name,version in expected.items()
             if version not in observed.get(name,set())}
    return {"classification":"SEPARATE_DEPENDENCY_SCAN_EVIDENCE_ONLY",
            "expected":expected,"observed":{n:sorted(v) for n,v in sorted(observed.items())},
            "missing_coverage":missing,"findings":findings,
            "blocking_occurrences":sum(v["severity"] in BLOCKING for v in findings),
            "security_gate":"BLOCKED" if missing or any(v["severity"] in BLOCKING for v in findings)
                            else "NO_BLOCKING_FINDINGS_REPORTED",
            "release_authorized":False,"production_admission":False}

def apply_age_module(result,raw):
    module=json.loads(raw)
    if not isinstance(module,dict) or set(module)-{"vulns"} or not isinstance(module.get("vulns",[]),list):
        raise ValueError("invalid OSV module query response")
    if any(not isinstance(v,dict) or not isinstance(v.get("id"),str) or not v["id"] for v in module.get("vulns",[])):
        raise ValueError("invalid module vulnerability identity")
    result=dict(result,age_module={"name":"filippo.io/age","version":"v1.4.0",
                "source":"OSV exact-version query","report_sha256":sha256(raw).hexdigest(),
                "findings":[v["id"] for v in module.get("vulns",[])]})
    if result["age_module"]["findings"]:
        result["security_gate"]="BLOCKED"
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    lock=sub.add_parser("lock")
    lock.add_argument("wheels",type=Path)
    lock.add_argument("output",type=Path)
    audit=sub.add_parser("assess")
    audit.add_argument("report",type=Path)
    audit.add_argument("output",type=Path)
    audit.add_argument("--scope",choices=("python","age"),required=True)
    audit.add_argument("--go-version")
    audit.add_argument("--age-module-report",type=Path)
    a=p.parse_args()
    if a.action=="lock":
        records=wheel_lock(a.wheels)
        a.output.mkdir(parents=True,exist_ok=True)
        (a.output/"wheel-records.json").write_text(json.dumps(records,indent=2,sort_keys=True)+"\n")
        (a.output/"observed-requirements.txt").write_text("".join(
            f"{n}=={r['version']} --hash=sha256:{r['sha256']}\n" for n,r in sorted(records.items())))
    else:
        expected=EXPECTED if a.scope=="python" else {"stdlib":a.go_version,"golang.org/x/crypto":"v0.59.0"}
        if a.scope=="age" and (a.go_version!="v1.27.5" or a.age_module_report is None):
            raise ValueError("pinned Go version and independent age module scan required")
        raw=a.report.read_bytes()
        result=assess(json.loads(raw),expected)
        result["report_sha256"]=sha256(raw).hexdigest()
        if a.scope=="age":
            module_raw=a.age_module_report.read_bytes()
            result=apply_age_module(result,module_raw)
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
        if result["missing_coverage"]:
            raise SystemExit("required package scan coverage missing")

if __name__=="__main__":
    main()
