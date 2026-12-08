"""Read-only scheduler reconciliation and detached synthetic evidence attestation.

External public key must be pinned by an operator. No production authority,
private-key provisioning, or claims of independent storage.
"""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import json
from .research_queue import Queue,TERMINAL
from .research_worker import verify
from .signed_budget import validate,verify_signature,hex_value,current,clock,timestamp
from .signed_pipeline import STAGES
from .experiment_registry import canonical,digest

DOMAIN=b"QUANTEDGE-SYNTHETIC-CUSTODY-V1\x00"
FILES=("dashboard.json","paper.sqlite3","report.json","signed-reconciliation.json")
MAX_FILE=32*1024*1024

def reconcile(queue,*,at=None):
    if type(queue) is not Queue:raise ValueError("synthetic queue required")
    at=current() if at is None else clock(at)
    with closing(queue.connect()) as db,db:
        db.execute("BEGIN");queue._check(db)
        ledger=queue.budget._inspect(db)
        if db.execute("PRAGMA foreign_key_check").fetchone():raise ValueError("queue reference mismatch")
        grants={r["grant_id"]:r for r in ledger["grants"]}
        records=[];seen=set()
        for jid,campaign,nonce,raw,submitted,expires,started,deadline,worker,status,ended,ev in db.execute(
            """SELECT j.id,j.campaign,j.nonce,j.envelope,j.submitted,j.expires,c.started,c.deadline,w.started,t.status,t.ended,t.evidence
            FROM job j LEFT JOIN claim c ON j.id=c.job_id LEFT JOIN worker_start w ON j.id=w.job_id LEFT JOIN terminal t ON j.id=t.job_id ORDER BY j.id"""):
            env=json.loads(raw);g=env["grant"];s=timestamp(submitted);e=timestamp(expires)
            if validate(env,queue.policy,at,require_active=False)!=jid or (campaign,nonce,expires)!=(g["campaign_id"],g["nonce"],g["expires"]) or not timestamp(g["not_before"])<=s<e:
                raise ValueError("queue authorization mismatch")
            r=grants.get(jid);claimed=started is not None
            if claimed!=(r is not None):raise ValueError("claim reservation mismatch")
            if r:
                seen.add(jid)
                a,d=timestamp(started),timestamp(deadline)
                if not s<=a<d<=e or r["allowance"]!=len(STAGES):raise ValueError("invalid reservation window")
                if worker is not None and not a<=timestamp(worker)<d:raise ValueError("invalid worker start")
                if r["trials"] and worker is None:raise ValueError("missing worker start")
                for trial,label in zip(r["trials"],STAGES):
                    if trial["label"]!=label or not timestamp(worker)<=timestamp(trial["started_at"])<d:
                        raise ValueError("operation outside worker lease")
            state=status or ("CLAIMED" if claimed else "QUEUED")
            evidence=json.loads(ev) if ev else None
            if status:
                if status not in TERMINAL or timestamp(ended)<s or (claimed and timestamp(ended)<timestamp(started)):
                    raise ValueError("invalid terminal state")
                if status=="EXPIRED" and (claimed or timestamp(ended)<e):raise ValueError("invalid expiry")
                if status=="INTERRUPTED" and (not claimed or timestamp(ended)<timestamp(deadline)):raise ValueError("invalid interruption")
                if status in ("COMPLETE","FAILED") and (not claimed or timestamp(ended)>=timestamp(deadline)):raise ValueError("invalid completion window")
            if state=="COMPLETE":
                if not r or len(r["trials"])!=len(STAGES) or any(t["status"]!="OK" for t in r["trials"]) or not r["closure"]:
                    raise ValueError("incomplete successful job")
                if type(evidence) is not dict or set(evidence)!={"signed_sha256","report_sha256","journal_head","operations","real_orders"} or evidence["operations"]!=len(STAGES) or evidence["real_orders"]!=0 or not all(hex_value(evidence[k],64) for k in ("signed_sha256","report_sha256","journal_head")):
                    raise ValueError("invalid completed evidence")
            records.append({"job_id":jid,"campaign_id":campaign,"status":state,"submitted":submitted,"expires":expires,
                "claimed_at":started,"deadline":deadline,"worker_started":worker,"ended":ended,"evidence":evidence,
                "reserved":r["allowance"] if r else 0,"trials":r["trials"] if r else [],"closure":r["closure"] if r else None,
                "needs_recovery":status is None and at>=timestamp(deadline if claimed else expires)})
        if seen!=set(grants):raise ValueError("unassociated budget reservation")
    return {"classification":"SYNTHETIC_SCHEDULER_RECONCILIATION_ONLY","policy_id":queue.policy.identity,
            "reserved":ledger["reserved"],"unallocated":ledger["unallocated"],"started":ledger["started"],
            "jobs":records,"production_admission":False,"promotion":"BLOCKED"}

def file_record(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size>MAX_FILE:raise ValueError("unsafe evidence file")
    h=sha256();size=0
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(65536),b""):
            size+=len(chunk)
            if size>MAX_FILE:raise ValueError("evidence size limit")
            h.update(chunk)
    return {"name":path.name,"bytes":size,"sha256":h.hexdigest()}

def payload(queue,jid):
    if not hex_value(jid,64):raise ValueError("invalid job identity")
    state=reconcile(queue);matches=[r for r in state["jobs"] if r["job_id"]==jid]
    if len(matches)!=1 or matches[0]["status"]!="COMPLETE":raise PermissionError("completed job required")
    row=matches[0];output=queue.root/("job-"+jid)
    if output.is_symlink() or not output.is_dir() or {p.name for p in output.iterdir()}!=set(FILES):
        raise ValueError("unexpected evidence directory")
    before=[file_record(output/name) for name in FILES]
    with closing(queue.connect()) as db:
        env=json.loads(db.execute("SELECT envelope FROM job WHERE id=?",(jid,)).fetchone()[0])
    checked=verify(output,queue.budget,{"job_id":jid,"envelope":env})
    if checked!=row["evidence"] or before!=[file_record(output/name) for name in FILES]:
        raise ValueError("retained job evidence changed")
    return {"schema":1,"classification":"SYNTHETIC_CUSTODY_ATTESTATION_ONLY","policy_id":queue.policy.identity,
        "job":row,"files":before,"production_admission":False,"holdout_release":False,"promotion":"BLOCKED"}

def message(body):
    return DOMAIN+canonical(body).encode()

def verify_attestation(queue,jid,envelope,*,custodian_key):
    if not hex_value(custodian_key,64) or custodian_key in (queue.policy.owner_key,queue.policy.reviewer_key):
        raise PermissionError("distinct pinned custodian key required")
    if type(envelope) is not dict or set(envelope)!={"payload","signature"}:raise ValueError("invalid attestation")
    body=payload(queue,jid)
    if canonical(envelope["payload"])!=canonical(body):raise ValueError("attested evidence mismatch")
    verify_signature(custodian_key,envelope["signature"],message(body))
    return {"status":"DETACHED_SYNTHETIC_SIGNATURE_VERIFIED","payload_sha256":digest(body),
            "custodian_key_sha256":sha256(bytes.fromhex(custodian_key)).hexdigest(),
            "independent_storage":"UNVERIFIED","production_admission":False,"promotion":"BLOCKED"}
