"""Separate UID, independently keyed online rollback-floor custody; fixture only."""
import argparse
import fcntl
import http.client
import os
from pathlib import Path
import ssl
import stat
import sys
from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c13_authority as a
from deployment import phase21c14_native_bridge as n

BASELINE="efbf84190261eb26fd74dcbabc18570cd5cb97eb"
C14_REPORT_PIN="70a869a6b23a0c2d354c2ab41de6d6bae809186af3800e7b22ec84a4d8b917c1"
PORT=18426
UID=11235
MANAGED_PREFIX="c15a"
APPLICATION_SRC=tuple("quantedge/"+name+".py" for name in (
    "__init__","admission","agent_profiles","experiment_registry","intelligence_architecture",
    "intelligence_budget","intelligence_capabilities","intelligence_checkpoint","intelligence_invocations",
    "intelligence_messaging","intelligence_portability","intelligence_providers","intelligence_specialists",
    "prospective_design","prospective_provider","provider_adapter","provider_credentials","provider_expenditure",
    "provider_integration","provider_readiness","provider_response"))
SRC=(*n.SRC,"deployment/phase21c15_floor.py","deployment/phase21c15_qualification.py",
     "tests/test_phase21c15_floor.py",*APPLICATION_SRC)
require=b.require

def source_receipt(commit):
    b.candidate(commit);root=Path(__file__).resolve().parents[1]
    return {"commit":commit,"files":{p:b.sha(a.regular(root/p)) for p in SRC}}

def binding(obj,c,m):
    n.binding(m,c)
    a.exact(obj,("classification","config_pin","native_binding_pin","source_pin","c14_summary_pin","endpoint",
                 "ca_pin","server_pin","client_pin","signer_pin"))
    require(obj["classification"]=="QE21C15_INDEPENDENT_FLOOR_BINDING_V1" and c["scope"]=="LOOPBACK"
            and obj["config_pin"]==a.digest(c) and obj["native_binding_pin"]==a.digest(m)
            and obj["source_pin"]==a.digest(source_receipt(c["commit"])) and obj["c14_summary_pin"]==C14_REPORT_PIN
            and obj["endpoint"]=={"ip":"127.0.0.1","port":PORT},"floor binding scope")
    pins=[obj[k] for k in ("ca_pin","server_pin","client_pin","signer_pin")]
    front={c["ca_pin"],c["audit_public_pin"],c["authority"]["cert_pin"],*[v["cert_pin"] for v in c["clients"].values()]}
    native={m[k] for k in ("native_ca_pin","native_server_pin","native_bridge_pin")}
    require(all(a.pin(v) for v in pins) and len(set(pins))==4 and not (front|native).intersection(pins),"separate floor trust")
    return obj

def managed_marker(req):
    return req["action"]=="write" and req["nonce"].startswith(MANAGED_PREFIX)

def managed_already_committed(state,req):
    return managed_marker(req) and any(managed_marker(row["request"]) and row["result"]=="COMMITTED"
           and row["request"]["value_hash"]==req["value_hash"] for row in state["events"])

def validate_managed_history(state):
    seen=set()
    for row in state["events"]:
        req=row["request"]
        if managed_marker(req) and row["result"]=="COMMITTED":
            require(req["value_hash"] not in seen,"duplicate committed managed task")
            seen.add(req["value_hash"])
    return state

def committed(c,m,f,s):
    return {**n.floor_for(c,m,s),"custody_binding_pin":a.digest(f)}

def receipt_body(c,m,f,s):
    return {"classification":"QE21C15_FLOOR_RECEIPT_ONLY","binding_pin":a.digest(f),"floor":committed(c,m,f,s)}

def verify_receipt(c,m,f,pub,row):
    require(b.sha(a.regular(pub,8192))==f["signer_pin"],"floor signer pin")
    body=o.verify_signed(pub,row,("classification","binding_pin","floor"))
    require(body["classification"]=="QE21C15_FLOOR_RECEIPT_ONLY" and body["binding_pin"]==a.digest(f),"floor receipt scope")
    fl=body["floor"]
    a.exact(fl,("config_pin","state_pin","sequence","epoch","version","native_binding_pin","native_commitment","custody_binding_pin"))
    require(fl["config_pin"]==a.digest(c) and fl["native_binding_pin"]==a.digest(m) and fl["custody_binding_pin"]==a.digest(f)
            and a.pin(fl["state_pin"]) and type(fl["sequence"]) is int and 0<=fl["sequence"]<=a.MAX_EVENTS
            and type(fl["epoch"]) is int and 1<=fl["epoch"]<=3 and type(fl["version"]) is int and 1<=fl["version"]<=a.MAX_EVENTS+1,
            "floor receipt identity")
    return fl

def native_floor(fl):return {k:v for k,v in fl.items() if k!="custody_binding_pin"}

class FloorStore:
    def __init__(self,c,m,f,root,signer):
        self.c=c;self.m=m;self.f=binding(f,c,m);self.root=a.private_dir(root);self.signer=a.private_dir(signer)
        require(b.sha(a.regular(self.signer/"public.pem",8192))==f["signer_pin"],"floor signer pin")
        a.regular(self.signer/"key.pem",16384,True)
        self.state=self.root/"state.json"
    def locked(self):
        fd=os.open(self.root/"lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        s=os.fstat(fd)
        if not (stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600):
            os.close(fd);raise ValueError("floor lock boundary")
        fcntl.flock(fd,fcntl.LOCK_EX);return os.fdopen(fd,"rb+")
    def current(self):return validate_managed_history(a.validate_state(self.c,a.read(self.state,True)))
    def initialize(self):
        with self.locked():a.atomic(self.state,a.initial(self.c),True)
    def signed(self,s):return o.signed(self.signer,receipt_body(self.c,self.m,self.f,s))
    def read(self):
        with self.locked():return self.signed(self.current())
    def publish(self,expected,event):
        with self.locked():
            s=self.current();require(expected==a.digest(committed(self.c,self.m,self.f,s)),"stale floor CAS")
            require(not managed_already_committed(s,event["request"]),"managed task already committed")
            nxt,row=a.advance(self.c,s,event["role"],event["request"])
            require(b.encoded(row)==b.encoded(event),"nonexact floor event")
            a.atomic(self.state,nxt);return self.signed(nxt)
    def report(self):
        with self.locked():
            s=self.current()
            return o.signed(self.signer,{"classification":"QE21C15_FLOOR_JOURNAL_ONLY","binding":self.f,"state":s,
                                      "floor":committed(self.c,self.m,self.f,s),**b.AUTHORITY})

class FloorHandler(a.Handler):
    def do_POST(self):
        store=self.server.store
        if self.client_address[0]!="127.0.0.1" or b.sha(self.connection.getpeercert(binary_form=True))!=store.f["client_pin"]:
            return self.answer(403,{"error":"denied"})
        try:
            lengths=self.headers.get_all("Content-Length",[])
            require(len(lengths)==1 and lengths[0].isascii() and lengths[0].isdigit() and 0<int(lengths[0])<=8192
                    and not self.headers.get_all("Transfer-Encoding") and self.headers.get("Content-Type")=="application/json","floor body")
            body=a.strict(self.rfile.read(int(lengths[0])))
            if self.path=="/v1/read":
                a.exact(body,());row=store.read()
            elif self.path=="/v1/publish":
                a.exact(body,("expected","event"));row=store.publish(body["expected"],body["event"])
            else:return self.answer(404,{"error":"denied"})
            return self.answer(200,row)
        except (ValueError,KeyError,TypeError,OSError):return self.answer(409,{"error":"floor refused"})

def floor_listener(store,ca,cert,key):
    require(a.cert_pin(ca)==store.f["ca_pin"] and a.cert_pin(cert)==store.f["server_pin"],"floor TLS pins")
    a.regular(key,16384,True);store.read()
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_verify_locations(cafile=str(ca))
    ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(str(cert),str(key))
    s=a.Server(("127.0.0.1",PORT),FloorHandler);s.store=store;s.tls=ctx;return s

class FloorClient:
    def __init__(self,c,m,f,ca,cert,key,pub):
        self.c=c;self.m=m;self.f=binding(f,c,m);self.pub=pub
        require(a.cert_pin(ca)==f["ca_pin"] and a.cert_pin(cert)==f["client_pin"],"floor client TLS pins")
        a.regular(key,16384,True);self.ctx=n.client_context(ca,cert,key)
    def call(self,path,body):
        conn=http.client.HTTPSConnection("127.0.0.1",PORT,context=self.ctx,timeout=4,source_address=("127.0.0.1",0))
        try:
            conn.connect();require(b.sha(conn.sock.getpeercert(binary_form=True))==self.f["server_pin"],"floor server pin")
            conn.request("POST",path,b.encoded(body),{"Content-Type":"application/json"});response=conn.getresponse()
            raw=response.read(a.MAX_BYTES+1);require(response.status==200,"floor refused")
            return verify_receipt(self.c,self.m,self.f,self.pub,a.strict(raw))
        except http.client.HTTPException as exc:raise ValueError("floor unavailable") from exc
        finally:conn.close()
    def read(self):return self.call("/v1/read",{})
    def publish(self,expected,event):return self.call("/v1/publish",{"expected":a.digest(expected),"event":event})

class Authority(n.NativeAuthority):
    """Authority has only remote floor receipt access; its local dir is intent-only."""
    def __init__(self,c,m,f,state_dir,intent_dir,backend,remote):
        super().__init__(c,m,state_dir,intent_dir,backend);self.f=binding(f,c,m);self.remote=remote
    def local_state(self):
        require(not self.floor.exists() and not self.floor.is_symlink(),"local floor forbidden")
        return a.validate_state(self.c,a.read(self.state,True)),self.remote.read()
    def checked(self):
        require(not self.has_pending(),"pending intent requires explicit reconciliation")
        s,fl=self.local_state();validate_managed_history(s)
        require(fl==committed(self.c,self.m,self.f,s),"remote floor mismatch")
        require(self.backend.observe()==n.native_expected(self.c,s),"native commitment mismatch")
        return s
    def initialize(self):
        with self.locked():
            require(not any(x.exists() or x.is_symlink() for x in (self.state,self.floor,self.pending)),"fresh authority files")
            s=a.initial(self.c)
            require(self.remote.read()==committed(self.c,self.m,self.f,s) and self.backend.observe()==n.native_expected(self.c,s),"genesis mismatch")
            a.atomic(self.state,s,True)
    def execute(self,role,peer_ip,peer_pin,req):
        require(role in a.ROLES and peer_ip==self.c["clients"][role]["ip"] and peer_pin==self.c["clients"][role]["cert_pin"],"peer identity mismatch")
        with self.locked():
            s=self.checked();public=a.public_request(req)
            require(not managed_already_committed(s,public),"managed task already committed")
            nxt,row=a.advance(self.c,s,role,public);p=n.intent_for(self.c,self.m,s,nxt,row)
            a.atomic(self.pending,p,True);self.inject("after_intent")
            if row["result"]=="COMMITTED" and row["request"]["action"]=="write":
                self.backend.write(p["before"]["native_commitment"],req,p["after"]["native_commitment"])
            require(self.backend.observe()==p["after"]["native_commitment"],"prepublication native mismatch")
            self.inject("after_native");a.atomic(self.state,nxt);self.inject("after_state")
            require(self.remote.publish(committed(self.c,self.m,self.f,s),row)==committed(self.c,self.m,self.f,nxt),"remote floor publication")
            self.inject("after_floor")
            require(self.remote.read()==committed(self.c,self.m,self.f,nxt) and self.backend.observe()==p["after"]["native_commitment"],"postpublication mismatch")
            self.clear_pending();require(self.checked()==nxt,"postpublication mismatch");return row
    def reconcile(self,pending_pin,floor_pin):
        with self.locked():
            p=a.read(self.pending,True);s,fl=self.local_state()
            require(a.pin(pending_pin) and a.pin(floor_pin) and a.digest(p)==pending_pin and a.digest(fl)==floor_pin,"external reconciliation pins")
            old,successor=n.intent_states(self.c,self.m,s,p)
            require(not managed_already_committed(old,p["event"]["request"]),"managed pending task already committed")
            validate_managed_history(successor)
            observed=self.backend.observe();decision,nxt=n.reconcile_decision(self.c,self.m,s,native_floor(fl),p,observed)
            if decision=="FORWARD_RECONCILED":
                if s!=nxt:a.atomic(self.state,nxt)
                target=committed(self.c,self.m,self.f,nxt)
                if fl!=target:require(self.remote.publish(fl,p["event"])==target,"remote reconcile")
            require(self.remote.read()==committed(self.c,self.m,self.f,nxt) and self.backend.observe()==n.native_expected(self.c,nxt),"reconciliation mismatch")
            self.clear_pending();require(self.checked()==nxt,"reconciliation postcheck")
            return {"decision":decision,"pending_pin":pending_pin,"prior_floor_pin":floor_pin,
                    "result_floor_pin":a.digest(committed(self.c,self.m,self.f,nxt)),"native":n.native_expected(self.c,nxt)}

def materials(root):
    pub=root/"public";c=a.config(a.read(pub/"config.json"));m=n.binding(a.read(pub/"native.json"),c)
    f=binding(a.read(pub/"floor-binding.json"),c,m);return pub,c,m,f

def main():
    p=argparse.ArgumentParser();p.add_argument("action",choices=("floor-init","floor-serve","floor-report","floor-deny-files","init","serve","probe","report","reconcile","deny-files","floor-direct","negative-cas"))
    p.add_argument("--root",type=Path,required=True);p.add_argument("--role",choices=a.ROLES);p.add_argument("--fault",choices=n.FAULTS)
    p.add_argument("--pending-pin");p.add_argument("--floor-pin");args=p.parse_args()
    root=args.root;pub,c,m,f=materials(root)
    try:
        if args.action.startswith("floor-") and args.action!="floor-direct":
            n.process_identity(UID);store=FloorStore(c,m,f,root/"custody",root/"floor-signer")
            if args.action=="floor-deny-files":
                for path in (root/"state/state.json",root/"bridge/key.pem",root/"native/key.pem",root/"authority/key.pem",root/"source/key.pem",root/"destination/key.pem"):
                    try:
                        with path.open("rb"):pass
                    except PermissionError:continue
                    raise ValueError("foreign authority or native private file accessible")
                print("DENIED")
            elif args.action=="floor-init":store.initialize()
            elif args.action=="floor-report":print(b.encoded(store.report()).decode(),end="")
            else:
                with floor_listener(store,pub/"floor-ca.pem",root/"floor-server/leaf.pem",root/"floor-server/key.pem") as server:
                    print("READY",flush=True);server.serve_forever()
            return
        role=(args.role or "authority") if args.action in ("floor-direct","deny-files") else "authority"
        n.process_identity(n.UIDS[role])
        if args.action=="deny-files":
            for path in (root/"custody/state.json",root/"floor-signer/key.pem",root/"floor-server/key.pem",root/"floor-client/key.pem"):
                if role=="authority" and path.parent.name=="floor-client":continue
                try:
                    with path.open("rb"):pass
                except PermissionError:continue
                raise ValueError("floor private file accessible")
            print("DENIED");return
        if args.action=="floor-direct":
            ctx=n.client_context(pub/"floor-ca.pem",root/role/"leaf.pem",root/role/"key.pem")
            conn=http.client.HTTPSConnection("127.0.0.1",PORT,context=ctx,timeout=3)
            try:
                conn.request("POST","/v1/read",b"{}\n",{"Content-Type":"application/json"});conn.getresponse()
            except (OSError,http.client.HTTPException):print("DENIED");return
            finally:conn.close()
            raise ValueError("foreign floor TLS accepted")
        remote=FloorClient(c,m,f,pub/"floor-ca.pem",root/"floor-client/leaf.pem",root/"floor-client/key.pem",pub/"floor-signing.pem")
        if args.action=="negative-cas":
            before=remote.read()
            try:remote.call("/v1/publish",{"expected":b.sha(b"stale"),"event":{}})
            except ValueError:require(remote.read()==before,"stale floor changed");print("DENIED");return
            raise ValueError("stale floor accepted")
        backend=n.Native(c,m,pub/"native-ca.pem",root/"bridge/leaf.pem",root/"bridge/key.pem");backend.login()
        engine=Authority(c,m,f,root/"state",root/"floor",backend,remote)
        if args.action=="init":engine.initialize()
        elif args.action=="serve":
            engine.fault=args.fault
            with a.listener(engine,pub/"front-ca.pem",root/"authority/leaf.pem",root/"authority/key.pem") as server:
                print("READY",flush=True);server.serve_forever()
        elif args.action=="probe":print(b.encoded(engine.snapshot()).decode(),end="")
        elif args.action=="report":print(b.encoded(n.signed_report(engine,root/"signer")).decode(),end="")
        else:print(b.encoded(engine.reconcile(args.pending_pin,args.floor_pin)).decode(),end="")
    except (ValueError,KeyError,TypeError,OSError,http.client.HTTPException) as exc:
        allowed=("remote floor mismatch","native commitment mismatch","pending intent requires explicit reconciliation","external reconciliation pins")
        print("BLOCKED: "+(str(exc) if str(exc) in allowed else type(exc).__name__),file=sys.stderr);sys.exit(3)

if __name__=="__main__":main()
