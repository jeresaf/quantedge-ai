"""Record limited upstream scope evidence without waiving scanner blockers."""
import hashlib
import json
import sys
from pathlib import Path

SQLITE_SOURCE="https://www.sqlite.org/cves.html"
BUSYBOX_SOURCE="https://lists.busybox.net/pipermail/busybox/2026-July/092392.html"
ALPINE_SOURCE="https://lists.alpinelinux.org/~alpine/apk-tools/%3C20241116073528.75a751c2%40gmacedo.com%3E"

def assess(surface, remediation, thresholds):
    executables=surface["executables"]
    findings=[]
    for blocker in remediation["blockers"]:
        ident=blocker["id"]
        note="REQUIRES_UPSTREAM_AND_RUNTIME_REVIEW"
        sources=[]
        if ident=="CVE-2026-119586" and blocker["origin"]=="sqlite":
            note=("SQLITE_CLI_NOT_ON_PATH_REQUIRES_FURTHER_PROOF" if executables["sqlite3"] is None
                  else "SQLITE_CLI_PRESENT_REQUIRES_REVIEW")
            sources=[SQLITE_SOURCE]
        if ident in ("CVE-2026-38753","CVE-2026-38754","CVE-2026-38755") and blocker["origin"]=="busybox":
            note="UPSTREAM_SEVERITY_DISAGREEMENT_REQUIRES_REVIEW"
            sources=[BUSYBOX_SOURCE]
        findings.append({"id":ident,"origin":blocker["origin"],"status":note,"sources":sources,
                         "waived":False})
    markers=[{"package":r["package"],"origin":r["origin"],"advisory_ids":r["advisory_ids"],
              "status":"ALPINE_NOT_AFFECTED_CONVENTION_REQUIRES_RECORD_REVIEW"}
             for r in thresholds["rows"] if r["status"]=="ZERO_THRESHOLD_REQUIRES_REVIEW"]
    return {"classification":"APPLICABILITY_REVIEW_ONLY","runtime_surface":surface,
            "findings":findings,"zero_markers":markers,"zero_marker_source":ALPINE_SOURCE,
            "verified_not_affected":0,"waivers":0,"security_gate":"BLOCKED",
            "release_authorized":False,"production_admission":False}

def main(root):
    root=Path(root)
    names=("runtime-surface.json","remediation-review.json","version-review.json")
    raw={n:(root/n).read_bytes() for n in names}
    parsed=[json.loads(raw[n]) for n in names]
    if parsed[1]["image_id"]!=parsed[2]["image_id"]:
        raise ValueError("image identity mismatch")
    result=assess(*parsed)
    result.update(image_id=parsed[1]["image_id"],source_commit=parsed[1]["source_commit"],
                  evidence_sha256={n:hashlib.sha256(v).hexdigest() for n,v in raw.items()})
    (root/"applicability-review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main(sys.argv[1])
