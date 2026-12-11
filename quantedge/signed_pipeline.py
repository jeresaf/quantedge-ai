"""Signed synthetic execution admission, with a fixed non-extensible work plan.

Production registry remains frozen. No provider, financial-data input, or
production keys. Trusted local code, clock and SQLite; not a sandbox.
"""
from pathlib import Path
from hashlib import sha256
from dataclasses import asdict
from . import synthetic_pipeline as pipeline
from .signed_budget import Budget,validate,current,clock
from .experiment_registry import canonical,digest
from .portfolio import PortfolioPolicy
from .portfolio_journal import PortfolioJournal

STAGES=("model-calibration","candidate-execution","control-0","control-1","control-2","control-3","control-4")

def mandate():
    segment,series=pipeline.fixture()
    # Bind all first-party Python implementation files, including transitive dependencies.
    root=Path(__file__).parent
    files={p.name:sha256(p.read_bytes()).hexdigest() for p in sorted(root.glob("*.py"))}
    return {"schema":1,"classification":"SYNTHETIC_SIGNED_PIPELINE_ONLY",
            "fixture_sha256":pipeline.fixture_digest(segment,series),
            "start":segment.bars[0].open_time.date().isoformat(),
            "end":segment.bars[-1].open_time.date().isoformat(),
            "policy":PortfolioPolicy().record(),"stages":STAGES,"attempts":len(STAGES),
            "code_sha256":files,"production_admission":False,"promotion":"BLOCKED"}

def run(budget,envelope,directory,*,at=None):
    return _run(budget,envelope,directory,at=at)

def _run(budget,envelope,directory,*,at=None,reserved_id=None,guard=None):
    if type(budget) is not Budget: raise ValueError("synthetic signed budget required")
    directory=Path(directory)
    if directory.exists() or directory.is_symlink(): raise ValueError("fresh output required")
    # A caller-supplied fixed clock exists solely for synthetic testing.
    def now(): return current() if at is None else clock(at)
    validate(envelope,budget.policy,now())
    g=envelope["grant"];m=mandate()
    if (g["campaign_id"]!=digest(m) or g["fixture_sha256"]!=m["fixture_sha256"]
        or (g["start"],g["end"])!=(m["start"],m["end"]) or g["attempts"]!=len(STAGES)):
        raise PermissionError("signed pipeline mandate mismatch")
    if reserved_id is None:
        gid=budget.admit(envelope,at=now())
    else:
        gid=validate(envelope,budget.policy,now())
        if gid!=reserved_id or guard is None: raise PermissionError("reserved queue claim required")
    receipts=[]
    def trial(label,inputs,operation):
        if len(receipts)>=len(STAGES) or label!=STAGES[len(receipts)]:
            raise ValueError("operation outside fixed signed plan")
        if label==STAGES[0] and inputs["fixture_sha256"]!=m["fixture_sha256"]:
            raise ValueError("fabricated fixture commitment mismatch")
        h=digest({"campaign_id":g["campaign_id"],"label":label,"inputs":inputs})
        # Live execution must let the budget sample time inside its write transaction.
        seq=budget._begin(gid,label,h,at=at,guard=guard)
        try:
            result=operation()
            result_hash=digest(result)
        except Exception as exc:
            budget.finish(gid,seq,"FAILED",digest({"error_type":type(exc).__name__}),at=now())
            raise
        budget.finish(gid,seq,"OK",result_hash,at=now())
        receipts.append({"seq":seq,"label":label,"input_sha256":h,"result_sha256":result_hash})
        return result
    try:
        report=pipeline._run(directory,trial)
        if tuple(x["label"] for x in receipts)!=STAGES: raise ValueError("incomplete signed pipeline")
        h=report["report_sha256"]
        if digest({k:v for k,v in report.items() if k!="report_sha256"})!=h or report["promotion"]!="BLOCKED" or report["production_admission"] is not False or report["real_orders"]!=0 or report["holdout_accessed"] is not False:
            raise ValueError("unexpected pipeline report")
        journal=PortfolioJournal.read_existing(directory/"paper.sqlite3",PortfolioPolicy()).inspect()
        if journal["head"]!=report["journal_head"] or journal["events"]!=report["journal_events"] or journal["state"]!=report["execution"]["state"]:
            raise ValueError("journal evidence mismatch")
        if digest(mandate())!=g["campaign_id"]: raise ValueError("mandate changed during execution")
        budget.close(gid,"synthetic pipeline complete",at=now())
    except Exception:
        budget.close(gid,"synthetic pipeline failed; no retry",at=now())
        raise
    retained=[r for r in budget.inspect()["grants"] if r["grant_id"]==gid]
    if len(retained)!=1 or retained[0]["allowance"]!=len(STAGES) or len(retained[0]["trials"])!=len(receipts) or retained[0]["closure"] is None:
        raise ValueError("budget evidence mismatch")
    for a,b in zip(receipts,retained[0]["trials"],strict=True):
        if b["status"]!="OK" or any(b[k]!=a[k] for k in a):
            raise ValueError("operation receipt mismatch")
    result={"schema":1,"status":"SIGNED_SYNTHETIC_PIPELINE_COMPLETE","grant_id":gid,
            "campaign_id":g["campaign_id"],"mandate":m,"pipeline_report_sha256":h,
            "journal_head":journal["head"],"reserved":len(STAGES),"completed":len(receipts),
            "receipts":receipts,"actual_ai_requests":0,"real_orders":0,
            "production_admission":False,"holdout_release":False,"promotion":"BLOCKED"}
    result=dict(result,sha256=digest(result))
    (directory/"signed-reconciliation.json").write_text(canonical(result)+"\n")
    return result
