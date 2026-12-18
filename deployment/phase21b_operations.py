"""Phase 21B.5/6 offline dual audit and synthetic configuration recovery.

Separate local sink processes and Ed25519 keys, signed witness checkpoints,
bounded strict event schema, fsync, explicit replay and durable locked journal.
Same OS user/filesystem: not physical or administrative independence, not
production service provisioning, real order/credential recovery or deployment.
"""
import argparse
from contextlib import contextmanager
import errno
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

from deployment import phase21b_boundary as b
from deployment.phase21b_renewal import atomic

BASELINE="8cc21c1e2baed2b0c491a0e79ef38fa185f53803"
SINKS=("sink-a","sink-b")
NAMES=(*SINKS,"witness")
ZERO="0"*64
CONFIGS={name:b.sha(("QE21B-SYNTHETIC-CONFIG:"+name).encode()) for name in ("baseline","candidate")}
PHASES=("PREPARE","COMMIT","ABORT","HEARTBEAT")
MAX_RECORDS=128
MAX_BYTES=512*1024
FRESHNESS=60
FAULTS=("after_lock","after_prepare","after_stage","after_decision","after_commit","after_abort")
ENV={"PATH":"/usr/bin:/bin","LANG":"C","OPENSSL_CONF":"/dev/null"}

def require(ok,msg): b.require(ok,msg)

def private(root):
    root=Path(root)
    require(root.is_dir() and not root.is_symlink(),"private fixture directory required")
    st=root.stat()
    require(st.st_uid==os.geteuid() and st.st_mode&0o077==0,"private fixture ownership/mode required")
    return root

def regular(path,limit=MAX_BYTES):
    path=Path(path)
    require(path.is_file() and not path.is_symlink(),"regular fixture file required")
    require(path.stat().st_size<=limit,"fixture size limit")
    return path.read_bytes()

def json_strict(raw):
    def unique(pairs):
        out={}
        for k,v in pairs:
            require(k not in out,"duplicate JSON key")
            out[k]=v
        return out
    value=json.loads(raw,object_pairs_hook=unique)
    require(raw==b.encoded(value),"noncanonical JSON")
    return value

def hexval(v,n=64):return type(v) is str and re.fullmatch("[0-9a-f]{"+str(n)+"}",v) is not None
def integer(v):return type(v) is int and 0<=v<=10**12

def openssl(*args,check=True):
    return subprocess.run(["openssl",*map(str,args)],env=ENV,capture_output=True,check=check,timeout=10)

def keypair(root):
    openssl("genpkey","-algorithm","ED25519","-out",root/"key.pem")
    (root/"key.pem").chmod(0o600)
    openssl("pkey","-in",root/"key.pem","-pubout","-out",root/"public.pem")

def signature(root,body):
    with tempfile.TemporaryDirectory(prefix="qe21-audit-sign-") as td:
        p=Path(td)/"body";p.write_bytes(b.canonical(body))
        return openssl("pkeyutl","-sign","-rawin","-inkey",root/"key.pem","-in",p).stdout.hex()

def verify_sig(public,body,sig):
    require(hexval(sig,128),"invalid signature shape")
    with tempfile.TemporaryDirectory(prefix="qe21-audit-verify-") as td:
        p=Path(td);(p/"body").write_bytes(b.canonical(body));(p/"sig").write_bytes(bytes.fromhex(sig))
        r=openssl("pkeyutl","-verify","-rawin","-pubin","-inkey",public,"-in",p/"body","-sigfile",p/"sig",check=False)
        require(r.returncode==0,"invalid audit signature")

def signed(root,body):
    row=dict(body,signature=signature(root,body))
    return dict(row,sha256=b.sha(b.canonical(row)))

def verify_signed(public,row,fields):
    require(type(row) is dict and set(row)==set(fields)|{"signature","sha256"},"unexpected signed schema")
    body={k:row[k] for k in fields}
    verify_sig(public,body,row["signature"])
    require(row["sha256"]==b.sha(b.canonical({k:v for k,v in row.items() if k!="sha256"})),"signed hash mismatch")
    return body

def event(attempt,phase,config,clock):
    require(integer(attempt) and attempt>0 and phase in PHASES and config in CONFIGS.values() and integer(clock),"invalid event")
    body={"attempt":attempt,"phase":phase,"config_sha256":config,"clock":clock}
    return dict(body,event_id=b.sha(b.canonical(body))[:32])

def validate_event(e):
    require(type(e) is dict and set(e)=={"attempt","phase","config_sha256","clock","event_id"},"unexpected audit event field")
    require(e==event(e["attempt"],e["phase"],e["config_sha256"],e["clock"]),"audit event mismatch")
    return e

def load_log(root,name,public_pin,event_check=validate_event):
    public=root/"public.pem";require(b.sha(regular(public,4096))==public_pin,"audit public key pin mismatch")
    raw=regular(root/"events.jsonl")
    require(not raw or raw.endswith(b"\n"),"partial audit record")
    lines=raw.splitlines(keepends=True);require(len(lines)<=MAX_RECORDS,"audit record limit")
    rows=[];prev=ZERO;ids=set()
    for i,line in enumerate(lines,1):
        row=json_strict(line)
        body=verify_signed(public,row,("sink","sequence","previous","event"))
        require(body["sink"]==name and type(body["sequence"]) is int and body["sequence"]==i and body["previous"]==prev,"audit chain mismatch")
        e=event_check(body["event"]);require(e["event_id"] not in ids,"duplicate audit event");ids.add(e["event_id"])
        rows.append(row);prev=row["sha256"]
    return rows

def head(rows):return rows[-1]["sha256"] if rows else ZERO
def events(rows):return [r["event"] for r in rows]
def event_digest(rows):return b.sha(b.canonical(events(rows)))

@contextmanager
def locked(path,shared=False):
    require(path.is_file() and not path.is_symlink(),"lock file unavailable")
    with path.open("rb") as f:
        fcntl.flock(f,fcntl.LOCK_SH if shared else fcntl.LOCK_EX);yield

def sink_append(root,name,public_pin,e,fault="none",event_check=validate_event):
    root=private(root);require(name in SINKS and hexval(public_pin),"unknown sink")
    event_check(e);require(fault in ("none","enospc","timeout-before","timeout-after"),"unknown injection")
    with locked(root/"lock"):
        rows=load_log(root,name,public_pin,event_check)
        existing=[r for r in rows if r["event"]["event_id"]==e["event_id"]]
        if existing:
            require(existing[0]["event"]==e,"conflicting event replay")
            return existing[0]
        require(len(rows)<MAX_RECORDS,"audit capacity exceeded")
        if fault=="timeout-before":time.sleep(4)
        if fault=="enospc":
            # Real ENOSPC from Linux fault device, not a host disk fill.
            try:
                with open("/dev/full","wb",buffering=0) as f:f.write(b"QE21B")
            except OSError as exc:
                require(exc.errno==errno.ENOSPC,"unexpected fault device errno")
                raise OSError(errno.ENOSPC,"fixture audit device full")
            raise ValueError("fault device did not fail")
        row=signed(root,{"sink":name,"sequence":len(rows)+1,"previous":head(rows),"event":e})
        raw=b.encoded(row)
        require((root/"events.jsonl").stat().st_size+len(raw)<=MAX_BYTES,"audit byte limit")
        fd=os.open(root/"events.jsonl",os.O_WRONLY|os.O_APPEND|os.O_NOFOLLOW)
        try:
            view=memoryview(raw)
            while view:
                n=os.write(fd,view);require(n>0,"audit write failed");view=view[n:]
            os.fsync(fd)
        finally:os.close(fd)
        if fault=="timeout-after":time.sleep(4)
        return row

class Audit:
    def __init__(self,root):
        self.root=private(root);self.control=private(root/"controller")
        self.trust=json_strict(regular(self.control/"trust.json",4096))
        require(set(self.trust)==set(NAMES) and all(hexval(v) for v in self.trust.values()),"invalid trust pins")
        require(b.sha(regular(root/"witness"/"public.pem",4096))==self.trust["witness"],"witness key pin mismatch")

    @classmethod
    def create(cls,root):
        root=Path(root);root.mkdir(mode=0o700)
        for name in (*NAMES,"controller"):
            p=root/name;p.mkdir(mode=0o700)
            if name in NAMES:keypair(p)
            if name in SINKS:(p/"events.jsonl").touch(mode=0o600);(p/"lock").touch(mode=0o600)
        trust={n:b.sha(regular(root/n/"public.pem",4096)) for n in NAMES}
        require(len(set(trust.values()))==3,"signing keys not distinct")
        atomic(root/"controller"/"trust.json",b.encoded(trust))
        (root/"controller"/"lock").touch(mode=0o600)
        a=cls(root);a.write_checkpoint({n:[] for n in SINKS},ZERO)
        return a

    def logs(self):return {n:load_log(self.root/n,n,self.trust[n]) for n in SINKS}
    def checkpoint(self):
        row=json_strict(regular(self.root/"witness"/"checkpoint.json",4096))
        x=verify_signed(self.root/"witness"/"public.pem",row,("count","heads","events_sha256","previous"))
        require(integer(x["count"]) and x["count"]<=MAX_RECORDS and set(x["heads"])==set(SINKS) and
                all(hexval(v) for v in (*x["heads"].values(),x["events_sha256"],x["previous"])),"invalid checkpoint")
        return row

    def verify_prefix(self,cp,logs):
        k=cp["count"]
        require(all(len(rows)>=k for rows in logs.values()),"audit truncation")
        prefixes={n:rows[:k] for n,rows in logs.items()}
        require(all(head(prefixes[n])==cp["heads"][n] and event_digest(prefixes[n])==cp["events_sha256"] for n in SINKS),"checkpoint mismatch")

    def exact(self,pin):
        cp=self.checkpoint();logs=self.logs()
        require(cp["sha256"]==pin,"checkpoint pin mismatch")
        self.verify_prefix(cp,logs)
        require(all(len(rows)==cp["count"] for rows in logs.values()),"uncheckpointed audit append")
        return cp

    def write_checkpoint(self,logs,previous):
        a,c=(logs[n] for n in SINKS)
        require(events(a)==events(c),"audit sink divergence")
        cp=signed(self.root/"witness",{"count":len(a),"heads":{n:head(logs[n]) for n in SINKS},
                                       "events_sha256":event_digest(a),"previous":previous})
        atomic(self.root/"witness"/"checkpoint.json",b.encoded(cp))
        return cp

    def append_process(self,n,e,fault):
        args=[sys.executable,"-m","deployment.phase21b_operations","sink-append",str(self.root/n),n,
              self.trust[n],b.canonical(e).decode(),"--fault",fault]
        try:
            r=subprocess.run(args,env=ENV,check=True,capture_output=True,timeout=1.5 if fault.startswith("timeout") else 20)
        except subprocess.TimeoutExpired as exc:raise RuntimeError("audit sink timeout") from exc
        except subprocess.CalledProcessError as exc:
            if fault=="enospc" and b"Errno 28" in exc.stderr:raise RuntimeError("audit sink ENOSPC") from exc
            raise RuntimeError("audit sink failed") from exc
        row=json.loads(r.stdout);require(row["event"]==e,"sink receipt mismatch")

    def publish(self,e,prior,fault=None):
        validate_event(e);require(hexval(prior),"invalid prior checkpoint")
        cp=self.checkpoint();logs=self.logs();self.verify_prefix(cp,logs)
        # Only exact one-event extension of the journal-pinned checkpoint can
        # be reconciled. If the witness already committed, do not append twice.
        if cp["sha256"]!=prior:
            require(cp["previous"]==prior and cp["count"]>0 and all(len(rows)==cp["count"] and rows[-1]["event"]==e for rows in logs.values()),"unexpected witness advancement")
            return cp["sha256"]
        k=cp["count"]
        for n,rows in logs.items():
            require(len(rows) in (k,k+1) and (len(rows)==k or rows[-1]["event"]==e),"unexpected audit tail")
            if len(rows)==k:self.append_process(n,e,fault[1] if fault and fault[0]==n else "none")
        logs=self.logs();self.verify_prefix(cp,logs)
        require(all(len(rows)==k+1 and rows[-1]["event"]==e for rows in logs.values()),"audit reconciliation mismatch")
        return self.write_checkpoint(logs,prior)["sha256"]

    def export(self,destination,pin):
        cp=self.exact(pin);p=Path(destination);p.mkdir(mode=0o700)
        for n in NAMES:
            dest=p/n;dest.mkdir(mode=0o700)
            for f in ("public.pem","events.jsonl") if n in SINKS else ("public.pem","checkpoint.json"):
                b.write_new(dest/f,regular(self.root/n/f))
        b.write_new(p/"trust.json",b.encoded(self.trust))
        b.write_new(p/"pinned-checkpoint.json",b.encoded({"sha256":cp["sha256"]}))
        return cp["sha256"]

def verify_export(root,trust_pin,checkpoint_pin,event_check=validate_event):
    root=Path(root);raw=regular(root/"trust.json",4096)
    require(hexval(trust_pin) and b.sha(raw)==trust_pin and hexval(checkpoint_pin),"independent pins required")
    trust=json_strict(raw);require(type(trust) is dict and set(trust)==set(NAMES) and all(hexval(v) for v in trust.values()) and len(set(trust.values()))==3,"invalid trust")
    require(b.sha(regular(root/"witness"/"public.pem",4096))==trust["witness"],"witness pin mismatch")
    cp=json_strict(regular(root/"witness"/"checkpoint.json",4096))
    verify_signed(root/"witness"/"public.pem",cp,("count","heads","events_sha256","previous"))
    require(cp["sha256"]==checkpoint_pin,"external checkpoint pin mismatch")
    logs={n:load_log(root/n,n,trust[n],event_check) for n in SINKS}
    require(events(logs[SINKS[0]])==events(logs[SINKS[1]]) and all(len(logs[n])==cp["count"] and head(logs[n])==cp["heads"][n] and event_digest(logs[n])==cp["events_sha256"] for n in SINKS),"public checkpoint mismatch")
    require(json_strict(regular(root/"pinned-checkpoint.json",4096))=={"sha256":checkpoint_pin},"export pin mismatch")
    return {"classification":"PHASE21B_PUBLIC_AUDIT_CHECKPOINT_VERIFIED_ONLY","signed_records":2*cp["count"],
            "events":cp["count"],"checkpoint_sha256":checkpoint_pin,"trust_sha256":trust_pin,**b.AUTHORITY}

class Controller:
    def __init__(self,root):
        self.root=private(root);self.audit=Audit(root);self.control=self.audit.control
        self.path=self.control/"state.json";self.config=self.control/"config.json"

    @classmethod
    def create(cls,root,now):
        require(integer(now),"invalid fixture clock")
        audit=Audit.create(root);c=cls(root);cp=audit.checkpoint()
        c.write_config(0,CONFIGS["baseline"])
        c.write({"mode":"ACTIVE","attempt":0,"config_sha256":CONFIGS["baseline"],"clock":now,
                 "checkpoint":cp["sha256"]})
        return c

    def write_config(self,attempt,digest):
        require(integer(attempt) and digest in CONFIGS.values(),"invalid synthetic config")
        atomic(self.config,b.encoded({"attempt":attempt,"config_sha256":digest}))
    def read(self):
        row=json_strict(regular(self.path,8192))
        require(type(row) is dict and row.get("sha256")==b.sha(b.canonical({k:v for k,v in row.items() if k!="sha256"})),"journal seal mismatch")
        state={k:v for k,v in row.items() if k!="sha256"}
        core={"mode","attempt","clock","checkpoint"}
        require(integer(state.get("attempt")) and integer(state.get("clock")) and hexval(state.get("checkpoint")),"invalid journal fields")
        if state.get("mode")=="ACTIVE":
            require(set(state)==core|{"config_sha256"} and state["config_sha256"] in CONFIGS.values(),"invalid active journal")
        else:
            require(state.get("mode")=="LOCKED" and set(state)==core|{"previous_config","target_config","stage"}
                    and state["previous_config"] in CONFIGS.values() and state["target_config"] in CONFIGS.values()
                    and state["stage"] in ("INTENT","PREPARED","ABORTING","COMMITTING","HEARTBEAT"),"invalid locked journal")
        return state
    def write(self,state):atomic(self.path,b.encoded(b.seal(state)))
    def lock(self,shared=False):return locked(self.control/"lock",shared)
    def config_matches(self,attempt,digest):
        return json_strict(regular(self.config,4096))=={"attempt":attempt,"config_sha256":digest}
    def active(self,s,now,fresh=True):
        require(s["mode"]=="ACTIVE" and integer(now) and now>=s["clock"],"locked or clock rollback")
        require(self.config_matches(s["attempt"],s["config_sha256"]),"configuration mismatch")
        self.audit.exact(s["checkpoint"])
        if fresh:require(now-s["clock"]<=FRESHNESS,"stale operational heartbeat")
    def monitor(self,now):
        errors=(ValueError,KeyError,TypeError,OSError,RuntimeError,subprocess.SubprocessError)
        def blocked(reason):
            return {"state":"BLOCKED_FIXTURE","reason":reason,"fixture_admission":False,**b.AUTHORITY}
        try:
            with self.lock(shared=True):
                s=self.read()
                if s["mode"]!="ACTIVE":return blocked("TRANSACTION_LOCKED")
                if not integer(now) or now<s["clock"]:return blocked("CLOCK_INVALID_OR_ROLLBACK")
                try:
                    if not self.config_matches(s["attempt"],s["config_sha256"]):return blocked("CONFIG_INTEGRITY")
                except errors:return blocked("CONFIG_INTEGRITY")
                try:self.audit.exact(s["checkpoint"])
                except errors:return blocked("AUDIT_INTEGRITY_OR_UNAVAILABLE")
                if now-s["clock"]>FRESHNESS:return blocked("STALE_HEARTBEAT")
                return {"state":"HEALTHY_FIXTURE","reason":"HEALTHY","fixture_admission":True,**b.AUTHORITY}
        except errors:return blocked("JOURNAL_OR_LOCK_UNAVAILABLE")

    def prepare(self,s,target,now,stage):
        p={"mode":"LOCKED","attempt":s["attempt"]+1,"previous_config":s["config_sha256"],
           "target_config":target,"clock":now,"checkpoint":s["checkpoint"],"stage":stage}
        self.write(p);return p

    def finalize(self,s,config):
        self.write({"mode":"ACTIVE","attempt":s["attempt"],"config_sha256":config,
                    "clock":s["clock"],"checkpoint":s["checkpoint"]})

    def fault(self,stage,crash):
        if stage==crash:os._exit(97)

    def apply(self,target,now,crash=None,sink_fault=None):
        require(target in CONFIGS.values() and (crash is None or crash in FAULTS),"invalid fixture change")
        with self.lock():
            s=self.read();self.active(s,now)
            p=self.prepare(s,target,now,"INTENT")
            self.fault("after_lock",crash)
            p["checkpoint"]=self.audit.publish(event(p["attempt"],"PREPARE",target,now),p["checkpoint"],
                                               sink_fault[1:] if sink_fault and sink_fault[0]=="prepare" else None)
            p["stage"]="PREPARED";self.write(p)
            self.fault("after_prepare",crash)
            self.write_config(p["attempt"],target)
            self.fault("after_stage",crash)
            p["stage"]="COMMITTING";self.write(p)
            self.fault("after_decision",crash)
            p["checkpoint"]=self.audit.publish(event(p["attempt"],"COMMIT",target,now),p["checkpoint"],
                                               sink_fault[1:] if sink_fault and sink_fault[0]=="commit" else None)
            self.fault("after_commit",crash)
            self.finalize(p,target)

    def heartbeat(self,now):
        with self.lock():
            s=self.read();self.active(s,now,fresh=False)
            p=self.prepare(s,s["config_sha256"],now,"HEARTBEAT")
            self.write_config(p["attempt"],p["target_config"])
            p["checkpoint"]=self.audit.publish(event(p["attempt"],"HEARTBEAT",p["target_config"],now),p["checkpoint"])
            self.finalize(p,p["target_config"])

    def recover(self,crash=None):
        with self.lock():
            p=self.read();require(p["mode"]=="LOCKED","no pending recovery")
            stage=p["stage"];attempt=p["attempt"];clock=p["clock"];target=p["target_config"];previous=p["previous_config"]
            if stage=="INTENT":
                p["checkpoint"]=self.audit.publish(event(attempt,"PREPARE",target,clock),p["checkpoint"])
                p["stage"]="PREPARED";self.write(p);stage="PREPARED"
            if stage=="PREPARED":
                # No durable commit decision: restore prior synthetic config
                # at a new monotonic attempt, never reactivate revoked secrets.
                self.audit.exact(p["checkpoint"])
                self.write_config(attempt,previous);p["stage"]="ABORTING";self.write(p);stage="ABORTING"
            if stage=="ABORTING":
                require(self.config_matches(attempt,previous),"rollback config mismatch")
                p["checkpoint"]=self.audit.publish(event(attempt,"ABORT",previous,clock),p["checkpoint"])
                self.fault("after_abort",crash);self.finalize(p,previous);return "ROLLED_BACK"
            if stage=="COMMITTING":
                require(self.config_matches(attempt,target),"committed config mismatch")
                p["checkpoint"]=self.audit.publish(event(attempt,"COMMIT",target,clock),p["checkpoint"])
                self.finalize(p,target);return "COMMITTED"
            if stage=="HEARTBEAT":
                self.write_config(attempt,target)
                p["checkpoint"]=self.audit.publish(event(attempt,"HEARTBEAT",target,clock),p["checkpoint"])
                self.finalize(p,target);return "HEARTBEAT"
            raise ValueError("unknown recovery state")

def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest="action",required=True)
    a=s.add_parser("sink-append");a.add_argument("root",type=Path);a.add_argument("name",choices=SINKS);a.add_argument("pin");a.add_argument("event");a.add_argument("--fault",default="none")
    a=s.add_parser("fault-worker");a.add_argument("root",type=Path);a.add_argument("clock",type=int);a.add_argument("crash",choices=FAULTS)
    a=s.add_parser("monitor");a.add_argument("root",type=Path);a.add_argument("--clock",type=int,required=True)
    a=s.add_parser("verify-export");a.add_argument("root",type=Path);a.add_argument("--trust-pin",required=True);a.add_argument("--checkpoint-pin",required=True)
    args=p.parse_args()
    if args.action=="sink-append":r=sink_append(args.root,args.name,args.pin,json.loads(args.event),args.fault)
    elif args.action=="verify-export":r=verify_export(args.root,args.trust_pin,args.checkpoint_pin)
    elif args.action=="monitor":r=Controller(args.root).monitor(args.clock)
    else:
        c=Controller(args.root)
        if args.crash=="after_abort":c.recover(crash=args.crash)
        else:c.apply(CONFIGS["candidate"],args.clock,crash=args.crash)
        raise ValueError("fault did not interrupt")
    print(b.canonical(r).decode())

if __name__=="__main__":main()
