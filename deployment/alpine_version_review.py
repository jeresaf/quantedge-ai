"""Compare advisory fix thresholds using the exact candidate's apk tool.
Threshold comparisons are not independent security clearance.
"""
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

def assess(inventory, compare):
    rows = []
    for package, installed in sorted(inventory["installed_packages"].items()):
        for advisory in inventory["advisories"]:
            if advisory["origin"] != installed["origin"]:
                continue
            for fix, ids in sorted(advisory["secfixes"].items()):
                version = installed["version"]
                if fix == "0":
                    status = "ZERO_THRESHOLD_REQUIRES_REVIEW"
                elif not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+~-]{0,127}", v) for v in (version, fix)):
                    status = "VERSION_COMPARISON_FAILED"
                else:
                    try:
                        sign = compare(version, fix)
                        status = {"<":"INSTALLED_BELOW_FIX","=":"INSTALLED_AT_OR_ABOVE_FIX",
                                  ">":"INSTALLED_AT_OR_ABOVE_FIX"}[sign]
                    except (KeyError, ValueError, OSError, subprocess.SubprocessError):
                        status = "VERSION_COMPARISON_FAILED"
                rows.append(dict(package=package, origin=installed["origin"],
                    installed=version, fix=fix, advisory_ids=ids,
                    channel=advisory["channel"], status=status))
    counts = {}
    for row in rows:
        status = row["status"]
        counts[status] = counts.get(status,0)+1
    return {"classification":"APK_FIX_THRESHOLD_REVIEW_ONLY","counts":counts,
            "rows":rows,"coverage":"UNVERIFIED","release_authorized":False,
            "production_admission":False}

def main(root,image):
    root = Path(root)
    if not re.fullmatch(r"sha256:[0-9a-f]{64}",image):
        raise ValueError("immutable image ID required")
    raw = (root/"secdb-review.json").read_bytes()
    # Deduplicate comparisons, run in a single restricted container, without shell interpolation.
    inventory = json.loads(raw)
    pairs = sorted({(p["version"],fix) for p in inventory["installed_packages"].values()
        for a in inventory["advisories"] if a["origin"] == p["origin"]
        for fix in a["secfixes"] if fix != "0" and all(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+~-]{0,127}",v) for v in (p["version"],fix))})
    if len(pairs)>10000:
        raise ValueError("comparison limit")
    code = """import json,sys,subprocess
pairs=json.load(sys.stdin)
out=[]
for a,b in pairs:
    r=subprocess.run(["apk","version","-t",a,b],capture_output=True,text=True,timeout=5)
    out.append(r.stdout.strip() if r.returncode==0 else "?")
print(json.dumps(out))
"""
    signs = []
    if pairs:
        run = subprocess.run(["docker","run","--rm","-i","--network","none","--read-only",
            "--cap-drop","ALL","--security-opt","no-new-privileges","--user","10001:10001",
            "--pids-limit","64","--memory","256m","--cpus","1","--entrypoint","python",
            image,"-c",code],input=json.dumps(pairs),text=True,capture_output=True,timeout=180,check=True)
        signs=json.loads(run.stdout)
        if len(signs)!=len(pairs):
            raise ValueError("comparison result count mismatch")
    lookup=dict(zip(pairs,signs))
    result=assess(inventory,lambda a,b:lookup[(a,b)])
    result.update(image_id=image,inventory_sha256=hashlib.sha256(raw).hexdigest())
    (root/"version-review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k!="rows"},sort_keys=True))

if __name__=="__main__":
    main(*sys.argv[1:])
