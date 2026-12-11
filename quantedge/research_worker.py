"""Fixed subprocess worker. Resource bounds, not OS security isolation."""
from pathlib import Path
from datetime import timedelta
import json
import os
import resource
import signal
import subprocess
import sys
from .signed_budget import Budget,Policy,current,timestamp
from .signed_pipeline import _run,STAGES
from .research_queue import Queue
from .worker_heartbeat import periodic
from .experiment_registry import canonical,digest
from .portfolio_journal import PortfolioJournal
from .portfolio import PortfolioPolicy
from .admin import load

LIMIT=2*1024*1024

def read_json(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size>LIMIT:raise ValueError("unsafe worker evidence")
    with path.open("rb") as f: raw=f.read(LIMIT+1)
    if len(raw)>LIMIT:raise ValueError("oversized worker evidence")
    return json.loads(raw)

def child():
    # Fixed code and fixed input schema; no arbitrary command or input dataset.
    resource.setrlimit(resource.RLIMIT_CPU,(60,60))
    resource.setrlimit(resource.RLIMIT_AS,(768*1024*1024,768*1024*1024))
    resource.setrlimit(resource.RLIMIT_FSIZE,(32*1024*1024,32*1024*1024))
    resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.umask(0o077)
    raw=sys.stdin.buffer.read(65537)
    if len(raw)>65536:raise ValueError("worker request too large")
    req=json.loads(raw)
    if type(req) is not dict or set(req)!={"policy","envelope","root","job_id","token"}:raise ValueError("invalid worker request")
    policy=Policy(**req["policy"])
    queue=Queue(Path(req["root"]),policy)
    jid=req["job_id"];token=req["token"]
    from .signed_budget import hex_value
    if not hex_value(jid,64) or not hex_value(token,64) or digest(req["envelope"]["grant"])!=jid:
        raise ValueError("invalid worker claim")
    queue.start_worker(jid,token)
    with periodic(queue,jid,token):
        _run(queue.budget,req["envelope"],queue.root/("job-"+jid),reserved_id=jid,guard=queue.guard(jid,token))

def verify(output,budget,job):
    signed=read_json(output/"signed-reconciliation.json")
    report=read_json(output/"report.json")
    if digest({k:v for k,v in signed.items() if k!="sha256"})!=signed["sha256"] or digest({k:v for k,v in report.items() if k!="report_sha256"})!=report["report_sha256"]:
        raise ValueError("worker evidence digest mismatch")
    if signed["grant_id"]!=job["job_id"] or signed["campaign_id"]!=job["envelope"]["grant"]["campaign_id"] or signed["pipeline_report_sha256"]!=report["report_sha256"] or signed["status"]!="SIGNED_SYNTHETIC_PIPELINE_COMPLETE" or signed["completed"]!=len(STAGES):
        raise ValueError("worker evidence identity mismatch")
    for r in (signed,report):
        if r["production_admission"] is not False or r["promotion"]!="BLOCKED" or r["real_orders"]!=0:raise ValueError("unexpected authority")
    if signed["holdout_release"] is not False or report["holdout_accessed"] is not False:raise ValueError("unexpected holdout authority")
    retained=[r for r in budget.inspect()["grants"] if r["grant_id"]==job["job_id"]]
    if len(retained)!=1 or retained[0]["allowance"]!=len(STAGES) or retained[0]["closure"] is None:
        raise ValueError("missing budget closure")
    trials=retained[0]["trials"]
    if tuple(t["label"] for t in trials)!=STAGES or len(signed["receipts"])!=len(STAGES) or any(t["status"]!="OK" or any(t[k]!=r[k] for k in ("seq","label","input_sha256","result_sha256")) for t,r in zip(trials,signed["receipts"],strict=True)):
        raise ValueError("budget receipt mismatch")
    journal=PortfolioJournal.read_existing(output/"paper.sqlite3",PortfolioPolicy()).inspect()
    dash=load(output/"dashboard.json")
    if journal["head"]!=signed["journal_head"] or journal["head"]!=report["journal_head"] or journal["state"]!=report["execution"]["state"] or journal["events"]!=report["journal_events"] or dash["journal_head"]!=journal["head"] or dash["portfolio"]!=journal["state"] or dash["research"]!=[report]:
        raise ValueError("paper evidence mismatch")
    return {"signed_sha256":signed["sha256"],"report_sha256":report["report_sha256"],"journal_head":journal["head"],"operations":len(trials),"real_orders":0}

def launch(cmd,root):
    return subprocess.Popen(cmd,cwd=root,env={"PATH":"/usr/bin:/bin","LANG":"C","TZ":"UTC"},stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)

def work_once(queue):
    if type(queue) is not Queue:raise ValueError("synthetic queue required")
    job=queue.claim()
    if job is None:return None
    jid=job["job_id"];output=queue.root/("job-"+jid)
    # Claim is durable before starting a child. A crash never schedules a retry.
    policy={k:getattr(queue.policy,k) for k in ("owner_key","reviewer_key","evidence_sha256","ceiling")}
    request=canonical({"policy":policy,"envelope":job["envelope"],"root":str(queue.root),"job_id":jid,"token":job["token"]}).encode()
    code_root=str(Path(__file__).resolve().parent.parent)
    cmd=[sys.executable,"-I","-c","import sys;sys.path.insert(0,sys.argv[1]);from quantedge.research_worker import child;child()",code_root]
    status="FAILED";evidence={"reason":"WORKER_FAILED_NO_RETRY"}
    try:
        if output.exists() or output.is_symlink():raise ValueError("unexpected output directory")
        remaining=(timestamp(job["deadline"])-current()).total_seconds()
        if remaining<=1:raise TimeoutError("lease too short")
        # No inherited provider credentials or arbitrary environment.
        with launch(cmd,queue.root) as p:
            try:p.communicate(request,timeout=min(90,remaining-1))
            except subprocess.TimeoutExpired:
                try:os.killpg(p.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                p.communicate();raise TimeoutError("worker timeout") from None
            if p.returncode:raise RuntimeError("worker failed")
        evidence=verify(output,queue.budget,job);status="COMPLETE"
    except Exception as exc:
        evidence={"reason":"WORKER_FAILED_NO_RETRY","error_type":type(exc).__name__}
    try:queue.finish(jid,job["token"],status,evidence)
    except PermissionError:
        queue.recover()
    return next(r for r in queue.inspect()["jobs"] if r["job_id"]==jid)
