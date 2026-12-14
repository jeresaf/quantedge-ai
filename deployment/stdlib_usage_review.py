"""Static source references and exact scanner observation comparison; no waivers."""
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

SCOPES=("quantedge","deployment","tests","tests_optional","examples")
TARGETS=("poplib","imaplib","tarfile","zipfile","shutil","socket","ssl","http",
         "urllib","email","ftplib","smtplib","subprocess","tempfile","sqlite3",
         "pickle","importlib","ctypes")
DYNAMIC_NAMES={"__import__","import_module","importlib.import_module","exec","eval"}

def references(raw):
    tree=ast.parse(raw)
    imports=[]
    dynamic=[]
    for node in ast.walk(tree):
        if isinstance(node,ast.Import):
            for alias in node.names:
                imports.append({"line":node.lineno,"module":alias.name,"kind":"import"})
        elif isinstance(node,ast.ImportFrom):
            module="."*node.level+(node.module or "")
            imports.append({"line":node.lineno,"module":module,"kind":"from",
                            "names":[a.name for a in node.names]})
        elif isinstance(node,ast.Call):
            f=node.func
            name=f.id if isinstance(f,ast.Name) else (
                f.value.id+"."+f.attr if isinstance(f,ast.Attribute) and isinstance(f.value,ast.Name) else None)
            if name in DYNAMIC_NAMES:
                dynamic.append({"line":node.lineno,"call":name})
    return sorted(imports,key=lambda r:(r["line"],r["module"])),sorted(dynamic,key=lambda r:(r["line"],r["call"]))

def source_audit(files):
    rows=[]
    counts={target:{scope:0 for scope in SCOPES} for target in TARGETS}
    seen=set()
    for path,raw in sorted(files.items()):
        p=PurePosixPath(path)
        if (p.is_absolute() or ".." in p.parts or str(p)!=path or path in seen
                or p.parts[0] not in SCOPES or p.suffix!=".py"):
            raise ValueError("unexpected source path")
        seen.add(path)
        imports,dynamic=references(raw)
        scope=p.parts[0]
        for row in imports:
            root=row["module"].split(".")[0]
            if root in counts:
                counts[root][scope]+=1
        rows.append({"path":path,"scope":scope,"sha256":hashlib.sha256(raw).hexdigest(),
                     "imports":imports,"potential_dynamic_calls":dynamic})
    if not rows or not any(r["scope"]=="quantedge" for r in rows):
        raise ValueError("application source inventory missing")
    return {"source_file_count":len(rows),"files":rows,"target_import_statement_counts":counts,
            "potential_dynamic_call_count":sum(len(r["potential_dynamic_calls"]) for r in rows),
            "analysis_scope":"DIRECT_SYNTACTIC_REFERENCES_ONLY",
            "indirect_imports_and_execution_reachability":"UNVERIFIED"}

def scan_rows(report):
    if not isinstance(report.get("matches"),list):
        raise ValueError("invalid Grype matches")
    rows=[]
    for match in report["matches"]:
        a,v=match["artifact"],match["vulnerability"]
        row={"id":v["id"],"package":a["name"],"version":a["version"],
             "severity":v.get("severity","Unknown"),"namespace":v.get("namespace"),
             "fix_state":(v.get("fix") or {}).get("state"),
             "reported_fixes":sorted((v.get("fix") or {}).get("versions") or [])}
        if not all(isinstance(row[k],str) and row[k] for k in ("id","package","version")):
            raise ValueError("incomplete vulnerability identity")
        rows.append(row)
    return rows

def reconcile_scans(alpine,scratch):
    a=scan_rows(alpine)
    s=scan_rows(scratch)
    def keys(rows):
        return Counter((r["id"],r["package"],r["version"]) for r in rows)
    ac,sc=keys(a),keys(s)
    def records(counter):
        return [{"id":k[0],"package":k[1],"version":k[2],"occurrences":n}
                for k,n in sorted(counter.items())]
    return {"alpine_occurrences":len(a),"scratch_occurrences":len(s),
            "shared_identity_occurrences":sum((ac&sc).values()),
            "alpine_only":records(ac-sc),"scratch_only":records(sc-ac),
            "alpine_observations":a,"scratch_observations":s,
            "identity_comparison_only":True,"missing_findings_are_not_remediation":True}

def main(root,commit):
    root=Path(root)
    if not re.fullmatch("[0-9a-f]{40}",commit):
        raise ValueError("invalid source commit")
    actual=subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip()
    if actual!=commit:
        raise ValueError("checkout commit mismatch")
    # Read tracked files from the commit, not a mutable checkout.
    paths=subprocess.check_output(["git","ls-tree","-r","--name-only","-z",commit,"--",*SCOPES]).decode().split("\0")
    files={p:subprocess.check_output(["git","show",commit+":"+p]) for p in paths if p.endswith(".py")}
    source=source_audit(files)
    raw={name:(root/name).read_bytes() for name in
         ("alpine/grype.json","scratch/grype.json","alpine/build-evidence.json",
          "scratch/experiment.json","scratch/scan-review.json")}
    base=json.loads(raw["alpine/build-evidence.json"])
    scratch=json.loads(raw["scratch/experiment.json"])
    scan=json.loads(raw["scratch/scan-review.json"])
    if base["source_commit"]!=commit or scratch["source_image_id"]!=base["image_id"]:
        raise ValueError("scanner lineage mismatch")
    if scan["evidence_sha256"]["grype.json"]!=hashlib.sha256(raw["scratch/grype.json"]).hexdigest():
        raise ValueError("scratch scanner digest mismatch")
    comparison=reconcile_scans(json.loads(raw["alpine/grype.json"]),json.loads(raw["scratch/grype.json"]))
    if comparison["scratch_occurrences"]!=scan["grype_matches"]:
        raise ValueError("scratch scanner count mismatch")
    result={"classification":"SOURCE_USAGE_AND_SCANNER_RECONCILIATION_ONLY",
            "source_commit":commit,"image_id":scratch["image_id"],"source_image_id":base["image_id"],
            "source_audit":source,"scanner_comparison":comparison,
            "evidence_sha256":{n:hashlib.sha256(v).hexdigest() for n,v in raw.items()},
            "verified_not_affected":0,"verified_fixes":0,"waivers":0,
            "coverage":"UNVERIFIED","security_gate":"BLOCKED",
            "release_authorized":False,"production_admission":False,"research_admission":False}
    (root/"stdlib-usage-review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"classification":result["classification"],"source_commit":commit,
                      "source_file_count":source["source_file_count"],
                      "target_import_statement_counts":source["target_import_statement_counts"],
                      "potential_dynamic_call_count":source["potential_dynamic_call_count"],
                      "scanner_comparison":{k:v for k,v in comparison.items() if k not in ("alpine_observations","scratch_observations")},
                      "security_gate":"BLOCKED"},sort_keys=True))

if __name__=="__main__":
    main(*sys.argv[1:])
