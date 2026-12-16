"""Phase 19A candidate source inventory and historical qualification matrix.

Git object identities are recorded, not asserted to be signed provenance.
Historical workflow references are not current-candidate qualification.
"""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
from .experiment_registry import canonical,digest
from .point_in_time_fixture import AUTHORITY
from deployment.r10_consolidated_review import BLOCKERS

CLASS="PHASE19_ENGINEERING_INVENTORY_ONLY"
BASELINES={
    "13":("365e136c2f1da95619577cf9e792a2a892b87ed1",49610325261,"Independent signed review fixture; admission blocked"),
    "14":("f6874c63976c54e0aad50016a017b0d4c25aee39",49629643595,"Offline agent orchestration"),
    "15":("a38f3f458de1cb309c1d30bc52ecda619664bb46",49641765333,"Fabricated research infrastructure"),
    "16":("fdddfbcbaf5c42076c8afab73be167d861845726",49702827200,"Fixed paper portfolio and recovery"),
    "17":("3c6a0ef821e11790936a28f656ee965d6ac99de2",49739967398,"Local HTTP and browser qualification"),
    "18":("cfec22429f80778c797d3675b07ed300027451e6",49782840754,"Isolated TLS container and retained recovery reports"),
}
REQUIREMENTS={
    "13":("quantedge/provider_monetary.py","deployment/d13_admission_review.py","deployment/d13_mtls_reservation.py"),
    "14":("quantedge/agent_queue.py","quantedge/agent_collaboration.py","quantedge/agent_profiles.py"),
    "15":("quantedge/phase15_report.py","quantedge/point_in_time_fixture.py","quantedge/admission.py",
          "evidence/prospective-protocol-draft-v1.json"),
    "16":("quantedge/phase16_report.py","quantedge/paper_risk_gateway.py","quantedge/paper_shutdown_recovery.py"),
    "17":("quantedge/control_centre.py","quantedge/control_read_models.py","deployment/phase17_browser.py"),
    "18":("quantedge/private_dashboard.py","quantedge/operational_audit.py","quantedge/dashboard_recovery.py",
          "quantedge/phase18_report.py","deployment/Dockerfile.dashboard","deployment/compose.dashboard.yaml"),
}
MAX_FILES=8192
MAX_BLOB=4*1024*1024

def require(ok,message):
    if not ok:raise ValueError(message)

def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args],timeout=30)

def tree(raw):
    require(type(raw) is bytes and 0<len(raw)<=4*1024*1024 and raw.endswith(b"\0"),"bounded Git tree required")
    result={}
    for line in raw[:-1].split(b"\0"):
        meta,name=line.split(b"\t",1);mode,kind,oid=meta.decode("ascii").split()
        path=name.decode("utf-8")
        require(path and not path.startswith("/") and all(p not in ("",".","..") for p in path.split("/"))
                and not any(ord(c)<32 or ord(c)==127 for c in path) and path not in result
                and mode in ("100644","100755","120000","160000")
                and kind in ("blob","commit") and re.fullmatch("[0-9a-f]{40}",oid),"invalid tree entry")
        result[path]={"mode":mode,"kind":kind,"git_oid":oid}
    require(len(result)<=MAX_FILES,"tree inventory exceeded")
    return result

def inventory(root,commit):
    root=Path(root).resolve()
    require(type(commit) is str and re.fullmatch("[0-9a-f]{40}",commit)
            and git(root,"rev-parse","HEAD").decode().strip()==commit,"exact checkout commit required")
    require(not git(root,"status","--porcelain","--untracked-files=no"),"tracked checkout differs from commit")
    entries=tree(git(root,"ls-tree","-r","-z",commit))
    components={}
    for phase,paths in REQUIREMENTS.items():
        baseline,run,scope=BASELINES[phase]
        # Shallow checkouts cannot establish ancestry; require full history in CI.
        subprocess.run(["git","-C",str(root),"merge-base","--is-ancestor",baseline,commit],check=True,timeout=30)
        sources={}
        for name in paths:
            require(name in entries and entries[name]["kind"]=="blob" and entries[name]["mode"] in ("100644","100755"),
                    "missing required implementation: "+name)
            path=root/name
            require(path.is_file() and path.resolve()==path and path.stat().st_size<=MAX_BLOB,"unsafe implementation path")
            raw=path.read_bytes()
            require(raw==git(root,"show",commit+":"+name),"implementation bytes differ from candidate")
            sources[name]=hashlib.sha256(raw).hexdigest()
        components[phase]={"baseline_commit":baseline,"baseline_run":run,"scope":scope,
                           "historical_status":"QUALIFIED_ENGINEERING_SCOPE_ONLY",
                           "candidate_requalification":"SEPARATE_EVIDENCE_REQUIRED",
                           "candidate_source_sha256":sources}
    body={"schema":1,"classification":CLASS,"candidate_commit":commit,"tracked_files":len(entries),
          "git_tree":entries,"components":components,"external_gate_blockers":list(BLOCKERS),
          "full_local_acceptance":"PENDING","release_status":"BLOCKED",**AUTHORITY}
    return dict(body,sha256=digest(body))

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--root",type=Path,default=Path("."))
    p.add_argument("--commit",required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    r=inventory(a.root,a.commit)
    with a.output.open("x") as f:f.write(canonical(r)+"\n")
    print(canonical({"candidate_commit":r["candidate_commit"],"tracked_files":r["tracked_files"],
                     "components":len(r["components"]),"inventory_sha256":r["sha256"],"promotion":"BLOCKED"}))

if __name__=="__main__":main()
