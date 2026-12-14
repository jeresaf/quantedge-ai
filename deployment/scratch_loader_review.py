"""Reconcile actual loader observations with static manifest candidates."""
import hashlib
import json
import re
import sys
from pathlib import Path

def parse_loader_targets(output):
    resolved={}
    for name,target in re.findall(r"(?m)^\s*(\S+)\s+=>\s+(/\S+)\s+\(",output):
        if name in resolved and resolved[name]!=target:
            raise ValueError("conflicting loader targets: "+name)
        resolved[name]=target
    return resolved

def assess(native,probe):
    if probe["uid"]!=10001 or probe["network_interfaces"]!=["lo"]:
        raise ValueError("unexpected probe isolation")
    rows={r["path"]:r for r in native["native_files"]}
    expected={p for p in rows if p.startswith("/usr/local/lib/python3.13/lib-dynload/")}
    seen=set()
    failures=[]
    for r in probe["modules"]:
        p=r["path"]
        if p not in expected or p in seen or r["sha256"]!=rows[p]["sha256"]:
            raise ValueError("module identity mismatch")
        seen.add(p)
        if r["returncode"]!=0 or r.get("module_file")!=p:
            failures.append({"path":p,"reason":"IMPORT_FAILED_OR_WRONG_FILE","returncode":r["returncode"]})
            continue
        mapped=set(r["mapped_paths"])
        if p not in mapped:
            failures.append({"path":p,"reason":"EXTENSION_NOT_MAPPED"})
        for dep in rows[p]["dependency_candidates"]:
            if not set(dep["candidate_paths"])&mapped:
                failures.append({"path":p,"reason":"DIRECT_DEPENDENCY_NOT_OBSERVED","needed":dep["needed"]})
    if seen!=expected or not expected:
        raise ValueError("incomplete extension probe")
    exec_paths=set()
    for r in probe["executables"]:
        p=r["path"]
        if p in exec_paths or p not in rows or r["sha256"]!=rows[p]["sha256"] or r["interpreter"]!=rows[p]["interpreter"]:
            raise ValueError("executable identity mismatch")
        exec_paths.add(p)
        if r["returncode"]!=0:
            failures.append({"path":p,"reason":"LOADER_LIST_FAILED"})
            continue
        resolved=parse_loader_targets(r["output"])
        observed=r["observed_targets"]
        if set(observed)!=set(resolved.values()):
            failures.append({"path":p,"reason":"LOADER_OBSERVATION_SET_DIFFERS"})
        for dep in rows[p]["dependency_candidates"]:
            target=resolved.get(dep["needed"])
            if not target:
                failures.append({"path":p,"reason":"LOADER_DEPENDENCY_NOT_REPORTED","needed":dep["needed"]})
                continue
            observation=observed.get(target,{})
            canonical=observation.get("canonical_path")
            # The actual container resolves the path, not a host lexical approximation.
            # Require the resolved bytes to match the precise static candidate.
            if (canonical not in dep["candidate_paths"] or canonical not in rows
                    or observation.get("sha256")!=rows[canonical]["sha256"]):
                failures.append({"path":p,"reason":"LOADER_TARGET_IDENTITY_DIFFERS",
                                 "needed":dep["needed"],"target":target,"canonical_path":canonical})
    if len(exec_paths)!=2 or "/usr/bin/openssl" not in exec_paths or not any(p.startswith("/usr/local/bin/python") for p in exec_paths):
        raise ValueError("required executable probes missing")
    return {"classification":"BOUNDED_DYNAMIC_LOADER_VERIFICATION_ONLY",
            "status":"PASS" if not failures else "REQUIRES_REVIEW",
            "extension_count":len(expected),"executable_count":len(exec_paths),"failures":failures,
            "full_native_execution_coverage":"UNVERIFIED","verified_build_provenance":0,
            "security_gate":"BLOCKED","source_blockers_inherited":True,
            "release_authorized":False,"production_admission":False}

def main(root,image,commit):
    p=Path(root)
    raw={n:(p/n).read_bytes() for n in ("native-review.json","loader-probe.json")}
    native,probe=[json.loads(raw[n]) for n in raw]
    if native["image_id"]!=image or native["source_commit"]!=commit or probe["native_review_sha256"]!=hashlib.sha256(raw["native-review.json"]).hexdigest():
        raise ValueError("loader lineage mismatch")
    r=assess(native,probe)
    r.update(image_id=image,source_image_id=native["source_image_id"],source_commit=commit,
             evidence_sha256={n:hashlib.sha256(v).hexdigest() for n,v in raw.items()})
    (p/"loader-review.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(json.dumps(r,sort_keys=True))
    if r["status"]!="PASS":
        raise SystemExit(1)

if __name__=="__main__":
    main(*sys.argv[1:])
