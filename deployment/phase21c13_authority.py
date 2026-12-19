"""C.13 bounded, online mTLS fencing authority for fabricated CAS data.

This is a new authority/service protocol, not an OpenBao replacement or a
production broker. The authority executes the operation (no offline grants).
A separately retained floor detects state-only rollback; trusted authority
operators must not roll back both. OWNER mode requires fresh isolated VMs;
LOOPBACK mode never constitutes owner/independent-host acceptance.
"""
import argparse
import fcntl
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import stat
import subprocess
import sys
import tempfile

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o

BASELINE="6253dc604a80559bae9e7d658364b78b3de36073"
C12_REPORT_PIN="4315d90d83553651bd7b1e5b35c9bb7443185ed4627396600f1d0d73a94dd714"
ATTEST="FRESH_ISOLATED_DISPOSABLE_VM_ONLY"
ROLES=("source","destination","operator")
ACTIONS=("read","write","drain","activate")
SCOPES=("LOOPBACK","OWNER_VM")
MAX_EVENTS=64
MAX_BYTES=512*1024
PORT=18423
GENESIS_VALUE="fabricated-"+"0"*32
SRC=("deployment/phase21c13_authority.py","deployment/phase21c13_qualification.py","tests/test_phase21c13_authority.py","deployment/phase21b_boundary.py","deployment/phase21b_operations.py")
ZERO="0"*64
require=b.require

def pin(s):return type(s) is str and re.fullmatch(r"[0-9a-f]{64}",s) is not None and s!=ZERO
def nonce(s):return type(s) is str and re.fullmatch(r"[0-9a-f]{32}",s) is not None
def exact(obj,keys):require(type(obj) is dict and set(obj)==set(keys),"unexpected object schema")
def digest(obj):return b.sha(b.encoded(obj))
def strict(raw):
    require(type(raw) is bytes and 0<len(raw)<=MAX_BYTES,"JSON size")
    def unique(pairs):
        d={}
        for k,v in pairs:
            require(k not in d,"duplicate JSON key");d[k]=v
        return d
    obj=json.loads(raw,object_pairs_hook=unique)
    require(b.encoded(obj)==raw,"noncanonical JSON")
    return obj

def regular(p,limit=MAX_BYTES,private=False):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and 0<st.st_size<=limit,"regular bounded file required")
        if private:require(st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o600,"private file boundary")
        with os.fdopen(os.dup(fd),"rb") as f:raw=f.read(limit+1)
        require(0<len(raw)<=limit,"file size")
        return raw
    finally:os.close(fd)

def read(p,private=False):return strict(regular(p,private=private))
def private_dir(p):
    p=Path(p).absolute();s=p.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700,
            "private directory required")
    require(p.resolve()==p,"symlink directory forbidden")
    return p

def atomic(path,obj,new=False):
    raw=b.encoded(obj);require(len(raw)<=MAX_BYTES,"state size")
    path=Path(path);parent=private_dir(path.parent)
    if new:require(not path.exists() and not path.is_symlink(),"fresh file required")
    else:regular(path,private=True)
    fd,temp=tempfile.mkstemp(prefix=".qe13-",dir=parent)
    try:
        with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
        if new:
            os.link(temp,path);os.unlink(temp)
        else:os.replace(temp,path)
        fd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.exists(temp):os.unlink(temp)

def source_receipt(commit):
    b.candidate(commit);base=Path(__file__).resolve().parents[1]
    return {"commit":commit,"files":{n:b.sha(regular(base/n)) for n in SRC}}

def cert_pin(path):
    # Exactly one leaf certificate; no additional PEM trust material.
    s=regular(path,16384).decode("ascii")
    require(s.count("-----BEGIN CERTIFICATE-----")==1 and s.count("-----END CERTIFICATE-----")==1,"leaf certificate inventory")
    return b.sha(ssl.PEM_cert_to_DER_cert(s))

def config(obj):
    exact(obj,("scope","commit","source_pin","run","c12_report_pin","authority","clients","ca_pin","audit_public_pin"))
    require(obj["scope"] in SCOPES and pin(obj["source_pin"]) and nonce(obj["run"]),"config scope")
    b.candidate(obj["commit"]);require(obj["c12_report_pin"]==C12_REPORT_PIN,"C12 baseline pin")
    require(obj["source_pin"]==digest(source_receipt(obj["commit"])),"exact source pin")
    require(pin(obj["ca_pin"]) and pin(obj["audit_public_pin"]),"authority pins")
    a=obj["authority"];exact(a,("ip","port","cert_pin","host_pin"));require(type(a["port"]) is int and a["port"]==PORT,"authority port")
    require(pin(a["cert_pin"]) and pin(a["host_pin"]),"authority identity")
    clients=obj["clients"];exact(clients,ROLES)
    addresses=[]
    for role in ROLES:
        row=clients[role];exact(row,("ip","cert_pin","host_pin"))
        require(pin(row["cert_pin"]) and pin(row["host_pin"]),"client identity")
        addresses.append(row["ip"])
    require(len(set(addresses))==3 and addresses[2]==a["ip"],"distinct client addresses / local operator")
    require(len({a["cert_pin"],*[row["cert_pin"] for row in clients.values()]})==4,"distinct leaf certs")
    require(len({a["host_pin"],clients["source"]["host_pin"],clients["destination"]["host_pin"]})==3
            and clients["operator"]["host_pin"]==a["host_pin"],"separate node bindings")
    for value in [a["ip"],*addresses]:
        ip=ipaddress.IPv4Address(value);require(str(ip)==value,"canonical IPv4 address")
        if obj["scope"]=="LOOPBACK":require(ip.is_loopback,"loopback fixture only")
        else:
            require(any(ip in ipaddress.IPv4Network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")),
                    "isolated RFC1918 address required")
    return obj

def load_config(path,expected):
    obj=config(read(path));require(pin(expected) and digest(obj)==expected,"external config pin mismatch");return obj

def host_pin(run):
    require(nonce(run),"invalid run")
    # Raw identifiers never exported; stable for a guest's lifetime.
    raw=regular("/etc/machine-id",256).strip()
    require(re.fullmatch(rb"[0-9a-f]{32}",raw) is not None and raw!=b"0"*32,"machine-id unavailable")
    return b.sha(b"qe13-host:"+run.encode()+b":"+raw)

def owner_preflight(c,role,attest):
    if c["scope"]=="LOOPBACK":return
    require(attest==ATTEST,"disposable owner VM attestation required")
    require(role in (*ROLES,"authority"),"unknown endpoint")
    def cmd(*args):
        return subprocess.run(args,check=False,env={"PATH":"/usr/bin:/bin","LANG":"C"},
                              capture_output=True,timeout=10)
    vm=cmd("systemd-detect-virt","--vm");container=cmd("systemd-detect-virt","--container")
    require(vm.returncode==0 and vm.stdout.strip() not in (b"",b"none") and container.returncode==1
            and container.stdout.strip()==b"none" and Path("/proc/1/comm").read_text().strip()=="systemd","actual non-container systemd VM required")
    require(not any(r.split()[1]=="00000000" for r in Path("/proc/net/route").read_text().splitlines()[1:] if r.split()),"IPv4 default route forbidden")
    require(not any(f[0]=="0"*32 and f[1]=="00" and f[-1]!="lo" and int(f[-2],16)&1
        for line in Path("/proc/net/ipv6_route").read_text().splitlines() if (f:=line.split())),"IPv6 default route forbidden")
    expected=c["authority"] if role=="authority" else c["clients"][role]
    require(host_pin(c["run"])==expected["host_pin"],"owner node mismatch")
    require(cmd("git","rev-parse","HEAD").stdout.decode().strip()==c["commit"],"checkout commit mismatch")
    require(cmd("git","symbolic-ref","-q","HEAD").returncode==1,"detached checkout required")
    require(cmd("git","status","--porcelain","--untracked-files=no").stdout==b"","dirty checkout")
    for n in SRC:
        r=cmd("git","show","HEAD:"+n)
        require(r.returncode==0 and r.stdout==regular(Path(__file__).resolve().parents[1]/n),"source mismatch")

def initial(c):
    return {"config_pin":digest(c),"epoch":1,"phase":"SOURCE_ACTIVE","version":1,
            "value_hash":b.sha(GENESIS_VALUE.encode()),"events":[]}

def request_shape(req):
    exact(req,("nonce","action","epoch","version","value"))
    require(nonce(req["nonce"]) and req["action"] in ACTIONS,"request action")
    require(type(req["epoch"]) is int and 1<=req["epoch"]<=3 and type(req["version"]) is int and 1<=req["version"]<=MAX_EVENTS+1,"request bounds")
    if req["action"]=="write":
        require(type(req["value"]) is str and re.fullmatch(r"fabricated-[0-9a-f]{32}",req["value"]) is not None,"fabricated value required")
    else:require(req["value"] is None,"extraneous value")
    return req

def public_request(req):
    request_shape(req)
    return {k:v for k,v in req.items() if k!="value"}|{"value_hash":b.sha(req["value"].encode()) if req["value"] is not None else None}

def check_public_request(req):
    exact(req,("nonce","action","epoch","version","value_hash"))
    require(nonce(req["nonce"]) and req["action"] in ACTIONS,"event action")
    require(type(req["epoch"]) is int and 1<=req["epoch"]<=3 and type(req["version"]) is int and 1<=req["version"]<=MAX_EVENTS+1,"event bounds")
    require(pin(req["value_hash"]) if req["action"]=="write" else req["value_hash"] is None,"event value")

def advance(c,state,role,req):
    check_public_request(req);require(role in ROLES,"unknown role")
    require(len(state["events"])<MAX_EVENTS,"journal full")
    s={k:v for k,v in state.items() if k!="events"};events=state["events"]
    phase=s["phase"];action=req["action"]
    if any(row["request"]["nonce"]==req["nonce"] for row in events):result="REPLAY"
    elif req["epoch"]!=s["epoch"]:result="STALE_EPOCH"
    elif role=="operator" and action in ("drain","activate"):
        if req["version"]!=s["version"]:result="CAS_MISMATCH"
        elif action=="drain" and phase=="SOURCE_ACTIVE":s["phase"]="DRAINED";s["epoch"]=2;result="COMMITTED"
        elif action=="activate" and phase=="DRAINED":s["phase"]="DESTINATION_ACTIVE";s["epoch"]=3;result="COMMITTED"
        else:result="DENIED"
    elif role!=("source" if phase=="SOURCE_ACTIVE" else "destination" if phase=="DESTINATION_ACTIVE" else None) or action not in ("read","write"):
        result="DENIED"
    elif action=="read":result="READ"
    elif req["version"]!=s["version"]:result="CAS_MISMATCH"
    else:s["version"]+=1;s["value_hash"]=req["value_hash"];result="COMMITTED"
    # Only digests of fabricated values and exact authenticated network identity.
    body={"sequence":len(events)+1,"previous":events[-1]["sha256"] if events else ZERO,
          "role":role,"peer_ip":c["clients"][role]["ip"],"peer_cert_pin":c["clients"][role]["cert_pin"],
          "host_pin":c["clients"][role]["host_pin"],"request":req,"result":result,
          "epoch":s["epoch"],"phase":s["phase"],"version":s["version"],"value_hash":s["value_hash"]}
    row=b.seal(body);s["events"]=[*events,row]
    return s,row

def validate_state(c,state):
    exact(state,("config_pin","epoch","phase","version","value_hash","events"))
    require(type(state["events"]) is list and len(state["events"])<=MAX_EVENTS,"event inventory")
    expected=initial(c)
    for row in state["events"]:
        require(type(row) is dict and row.get("role") in ROLES,"row identity")
        expected,want=advance(c,expected,row["role"],row["request"])
        require(b.encoded(row)==b.encoded(want),"journal replay mismatch")
    require(b.encoded(state)==b.encoded(expected),"state replay mismatch")
    return state

def floor_for(c,state):
    return {"config_pin":digest(c),"state_pin":digest(state),"sequence":len(state["events"]),
            "epoch":state["epoch"],"version":state["version"]}

class Authority:
    def __init__(self,c,state_dir,floor_dir):
        self.c=config(c);self.state_dir=private_dir(state_dir);self.floor_dir=private_dir(floor_dir)
        require(self.state_dir!=self.floor_dir and self.state_dir not in self.floor_dir.parents and self.floor_dir not in self.state_dir.parents,
                "separate non-nested floor and state directories")
        self.state=self.state_dir/"state.json";self.floor=self.floor_dir/"floor.json";self.lock=self.floor_dir/"lock"
    def locked(self):
        fd=os.open(self.lock,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        s=os.fstat(fd)
        if not (stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600):
            os.close(fd);raise ValueError("lock boundary")
        fcntl.flock(fd,fcntl.LOCK_EX);return os.fdopen(fd,"rb+")
    def initialize(self):
        with self.locked():
            require(not self.state.exists() and not self.floor.exists() and not self.state.is_symlink() and not self.floor.is_symlink(),"never reinitialize existing state")
            s=initial(self.c);atomic(self.state,s,True);atomic(self.floor,floor_for(self.c,s),True)
    def checked(self):
        s=validate_state(self.c,read(self.state,True))
        require(b.encoded(read(self.floor,True))==b.encoded(floor_for(self.c,s)),"state/floor mismatch: fail stop")
        return s
    def snapshot(self):
        with self.locked():return self.checked()
    def execute(self,role,peer_ip,peer_pin,req):
        require(role in ROLES and peer_ip==self.c["clients"][role]["ip"] and peer_pin==self.c["clients"][role]["cert_pin"],"peer identity mismatch")
        with self.locked():
            s=self.checked();n,row=advance(self.c,s,role,public_request(req))
            # If interrupted anywhere between these durable publications, the
            # next request denies; no automatic rollback or repair.
            atomic(self.state,n)
            if self.c["scope"]=="LOOPBACK" and getattr(self,"after_state_fault",None) is not None:self.after_state_fault()
            atomic(self.floor,floor_for(self.c,n))
            require(self.checked()==n,"postpublication mismatch")
            return row

def tls_config(c,ca,cert,key,role):
    require(cert_pin(ca)==c["ca_pin"],"CA pin mismatch")
    p=c["authority"] if role=="authority" else c["clients"][role]
    require(cert_pin(cert)==p["cert_pin"],"leaf pin mismatch")
    regular(key,16384,True)
    if role=="authority":
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.verify_mode=ssl.CERT_REQUIRED;ctx.load_verify_locations(cafile=str(ca))
    else:ctx=ssl.create_default_context(cafile=str(ca))
    ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(cert),keyfile=str(key));return ctx

class Handler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.0"
    def log_message(self,*args):pass
    def answer(self,status,body):
        raw=b.encoded(body);self.send_response(status);self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(raw)));self.send_header("Cache-Control","no-store");self.end_headers();self.wfile.write(raw)
    def do_POST(self):
        if self.path!="/v1/execute":return self.answer(404,{"error":"denied"})
        try:
            ip=self.client_address[0];leaf=b.sha(self.connection.getpeercert(binary_form=True))
            roles=[role for role,v in self.server.a.c["clients"].items() if v["ip"]==ip and v["cert_pin"]==leaf]
            if len(roles)!=1:return self.answer(403,{"error":"denied"})
            lengths=self.headers.get_all("Content-Length",[])
            require(len(lengths)==1 and lengths[0].isascii() and lengths[0].isdigit() and 0<int(lengths[0])<=4096
                    and not self.headers.get_all("Transfer-Encoding") and self.headers.get("Content-Type")=="application/json","invalid HTTP body")
            req=request_shape(strict(self.rfile.read(int(lengths[0]))))
        except (ValueError,KeyError,TypeError,OSError):return self.answer(400,{"error":"invalid"})
        try:row=self.server.a.execute(roles[0],ip,leaf,req)
        except (ValueError,KeyError,TypeError,OSError):return self.answer(503,{"error":"authority unavailable"})
        return self.answer(200,{"record":row})
    def do_GET(self):return self.answer(405,{"error":"denied"})

class Server(ThreadingHTTPServer):
    daemon_threads=True
    allow_reuse_address=True
    def handle_error(self,request,client_address):
        # Boundary failures must not emit peer request content or tracebacks.
        pass
    def get_request(self):
        s,addr=super().get_request();s.settimeout(3)
        try:return self.tls.wrap_socket(s,server_side=True),addr
        except (OSError,ssl.SSLError):s.close();raise

def listener(a,ca,cert,key):
    a.snapshot();ctx=tls_config(a.c,ca,cert,key,"authority")
    s=Server((a.c["authority"]["ip"],PORT),Handler);s.a=a;s.tls=ctx
    return s

def request(c,role,ca,cert,key,req,timeout=3):
    request_shape(req);ctx=tls_config(c,ca,cert,key,role)
    h=c["authority"];v=c["clients"][role]
    conn=http.client.HTTPSConnection(h["ip"],PORT,context=ctx,timeout=timeout,source_address=(v["ip"],0))
    try:
        conn.connect();require(b.sha(conn.sock.getpeercert(binary_form=True))==h["cert_pin"],"authority exact leaf mismatch")
        conn.request("POST","/v1/execute",body=b.encoded(req),headers={"Content-Type":"application/json"})
        obj=conn.getresponse();raw=obj.read(MAX_BYTES+1)
        require(len(raw)<=MAX_BYTES,"response bound")
        if obj.status!=200:return {"status":obj.status,"response":strict(raw)}
        ans=strict(raw);exact(ans,("record",));row=ans["record"]
        require(row["role"]==role and row["peer_ip"]==v["ip"] and row["peer_cert_pin"]==v["cert_pin"]
                and row["request"]==public_request(req) and row["sha256"]==b.sha(b.canonical({k:z for k,z in row.items() if k!="sha256"})),"response binding")
        return {"status":200,"response":ans}
    finally:conn.close()

def partition_probe(c,role):
    require(role in ("source","destination"),"partition role")
    return {"nonce":b.sha((c["run"]+":partition-probe:"+role).encode())[:32],
        "action":"write" if role=="source" else "read","epoch":1 if role=="source" else 3,
        "version":2 if role=="source" else 3,"value":"fabricated-"+"b"*32 if role=="source" else None}

def client_receipt(c,role,req,out,cert,key):
    """Sign only the exact observed result; private client key stays local."""
    v=c["clients"][role];require(cert_pin(cert)==v["cert_pin"],"client receipt leaf mismatch")
    regular(key,16384,True)
    body={"classification":"PHASE21C13_CLIENT_OBSERVATION_ONLY","config_pin":digest(c),
          "role":role,"host_pin":v["host_pin"],"request":public_request(req),"outcome":out}
    with tempfile.TemporaryDirectory(prefix="qe13-sign-") as tmp:
        p=Path(tmp)/"body";p.write_bytes(b.canonical(body))
        r=subprocess.run(["openssl","pkeyutl","-sign","-rawin","-inkey",str(key),"-in",str(p)],
                         capture_output=True,check=True,timeout=10)
    require(len(r.stdout)==64,"Ed25519 client signing identity required")
    row=dict(body,signature=r.stdout.hex());return b.seal(row)

def check_receipt(c,role,req,expected,row,cert):
    v=c["clients"][role];require(cert_pin(cert)==v["cert_pin"],"receipt certificate pin")
    with tempfile.TemporaryDirectory(prefix="qe13-verify-") as tmp:
        pub=Path(tmp)/"public.pem"
        r=subprocess.run(["openssl","x509","-in",str(cert),"-pubkey","-noout"],capture_output=True,check=True,timeout=10)
        pub.write_bytes(r.stdout)
        body=o.verify_signed(pub,row,("classification","config_pin","role","host_pin","request","outcome"))
    require(b.encoded(body)==b.encoded({"classification":"PHASE21C13_CLIENT_OBSERVATION_ONLY","config_pin":digest(c),
           "role":role,"host_pin":v["host_pin"],"request":public_request(req),"outcome":expected}),"client observation mismatch")

def verify_observations(body,observations,certs):
    c=body["config"];verify_plan(body);exact(certs,ROLES)
    exact(observations,("network_plan","partition_observations"));exact(observations["partition_observations"],("source","destination"))
    steps=plan(c);rows=observations["network_plan"]
    require(type(rows) is list and len(rows)==len(steps),"client observation inventory")
    for observed,step,event in zip(rows,steps,body["state"]["events"]):
        role=step["role"];check_receipt(c,role,step["request"],{"status":200,"response":{"record":event}},observed,certs[role])
    for role in ("source","destination"):
        check_receipt(c,role,partition_probe(c,role),{"status":0,"response":{"error":"authority unavailable; no local fallback"}},
                      observations["partition_observations"][role],certs[role])
    return len(rows)+2

def report(a,sign_dir):
    sign_dir=private_dir(sign_dir);regular(sign_dir/"key.pem",16384,True)
    require(b.sha(regular(sign_dir/"public.pem",8192))==a.c["audit_public_pin"],"audit key pin")
    s=a.snapshot()
    body={"classification":"PHASE21C13_AUTHORITY_JOURNAL_ONLY","config":a.c,"state":s,"floor":floor_for(a.c,s),
          "actual_native_backend":False,"physical_host_independently_attested":False,"production_application_integrated":False,**b.AUTHORITY}
    return o.signed(sign_dir,body)

def verify_report(obj,pub,pin_expected,c_pin):
    require(pin(pin_expected) and digest(obj)==pin_expected,"report external pin")
    fields=("classification","config","state","floor","actual_native_backend","physical_host_independently_attested","production_application_integrated",*b.AUTHORITY)
    body=o.verify_signed(pub,obj,fields)
    c=config(body["config"]);require(digest(c)==c_pin and b.sha(regular(pub,8192))==c["audit_public_pin"],"trust pin")
    validate_state(c,body["state"])
    require(b.encoded(body)==b.encoded({"classification":"PHASE21C13_AUTHORITY_JOURNAL_ONLY","config":c,"state":body["state"],
        "floor":floor_for(c,body["state"]),"actual_native_backend":False,"physical_host_independently_attested":False,
        "production_application_integrated":False,**b.AUTHORITY}),"report scope")
    return body

def plan(c):
    """Exact network scenario. Nonces are domain-separated by the fresh run."""
    rows=[]
    def case(label,role,action,epoch,version,result,out_epoch,out_version,value=None,replay=None):
        req={"nonce":b.sha((c["run"]+":"+label).encode())[:32] if replay is None else rows[replay]["request"]["nonce"],
             "action":action,"epoch":epoch,"version":version,"value":value}
        rows.append({"label":label,"role":role,"request":req,"expected":result,"result_epoch":out_epoch,"result_version":out_version})
    a="fabricated-"+"a"*32;d="fabricated-"+"d"*32
    case("source_initial_read","source","read",1,1,"READ",1,1)
    case("destination_before_cutover","destination","read",1,1,"DENIED",1,1)
    case("premature_activation","operator","activate",1,1,"DENIED",1,1)
    case("source_cas","source","write",1,1,"COMMITTED",1,2,a)
    case("source_stale_cas","source","write",1,1,"CAS_MISMATCH",1,2,a)
    case("source_wrong_role","source","drain",1,2,"DENIED",1,2)
    case("operator_stale_drain","operator","drain",1,1,"CAS_MISMATCH",1,2)
    case("drain","operator","drain",1,2,"COMMITTED",2,2)
    case("source_during_drain","source","read",2,2,"DENIED",2,2)
    case("destination_during_drain","destination","read",2,2,"DENIED",2,2)
    case("activate","operator","activate",2,2,"COMMITTED",3,2)
    case("source_old_epoch","source","read",1,2,"STALE_EPOCH",3,2)
    case("source_current_epoch","source","read",3,2,"DENIED",3,2)
    case("destination_initial_read","destination","read",3,2,"READ",3,2)
    case("destination_cas","destination","write",3,2,"COMMITTED",3,3,d)
    case("destination_exact_replay","destination","write",3,2,"REPLAY",3,3,d,replay=14)
    case("destination_stale_cas","destination","write",3,2,"CAS_MISMATCH",3,3,d)
    case("operator_cannot_reopen_source","operator","drain",3,3,"DENIED",3,3)
    case("destination_final_read","destination","read",3,3,"READ",3,3)
    return rows

def verify_plan(body):
    c=body["config"];s=body["state"];steps=plan(c)
    require(len(s["events"])==len(steps),"qualification journal length")
    for row,w in zip(s["events"],steps):
        require(row["role"]==w["role"] and row["request"]==public_request(w["request"]) and row["result"]==w["expected"] and
                row["epoch"]==w["result_epoch"] and row["version"]==w["result_version"],"qualification mismatch: "+w["label"])
    require(s["phase"]=="DESTINATION_ACTIVE" and s["value_hash"]==b.sha(("fabricated-"+"d"*32).encode()),"final state")
    return len(steps)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("action",choices=("host-pin","source-pin","cert-pin","config-pin","plan","init","serve","request","report","verify","verify-plan","verify-owner-bundle"))
    for n in ("config","config-pin","state-dir","floor-dir","ca","cert","key","role","attest","input","output","sign-dir","public","report-pin","run","commit","observations","cert-dir"):
        p.add_argument("--"+n)
    x=p.parse_args()
    try:
        if x.action=="host-pin":print(host_pin(x.run));return
        if x.action=="source-pin":print(digest(source_receipt(x.commit)));return
        if x.action=="cert-pin":print(cert_pin(x.cert));return
        if x.action=="config-pin":print(digest(config(read(x.config))));return
        if x.action in ("verify","verify-plan","verify-owner-bundle"):
            obj=verify_report(read(x.input),Path(x.public),x.report_pin,x.config_pin)
            if x.action!="verify":verify_plan(obj)
            if x.action=="verify-owner-bundle":
                require(obj["config"]["scope"]=="OWNER_VM","owner VM scope required")
                count=verify_observations(obj,read(x.observations),{r:Path(x.cert_dir)/(r+".pem") for r in ROLES})
                print(b.encoded({"classification":"PHASE21C13_OWNER_SIGNED_EVIDENCE_RECONCILED_ONLY","events":len(obj["state"]["events"]),
                      "signed_client_observations":count,"physical_host_independently_attested":False,
                      "actual_native_backend":False,"production_application_integrated":False,**b.AUTHORITY}).decode(),end="");return
            print(b.encoded({"classification":"PHASE21C13_SIGNED_JOURNAL_VERIFIED_ONLY","events":len(obj["state"]["events"]),"scope":obj["config"]["scope"],"exact_network_plan_verified":x.action=="verify-plan",**b.AUTHORITY}).decode(),end="");return
        c=load_config(x.config,x.config_pin)
        if x.action=="plan":
            atomic(Path(x.output),{"config_pin":digest(c),"steps":plan(c),"partition_requests":{r:partition_probe(c,r) for r in ("source","destination")}},True);return
        if x.action=="request":
            owner_preflight(c,x.role,x.attest)
            req=request_shape(read(x.input));cert=Path(x.cert);key=Path(x.key);ca=Path(x.ca)
            # Validate local material before interpreting a network failure.
            tls_config(c,ca,cert,key,x.role)
            try:out=request(c,x.role,ca,cert,key,req)
            except (OSError,http.client.HTTPException):out={"status":0,"response":{"error":"authority unavailable; no local fallback"}}
            signed=client_receipt(c,x.role,req,out,cert,key)
            atomic(Path(x.output),signed,True);print(b.encoded(signed).decode(),end="");return
        owner_preflight(c,"authority",x.attest);a=Authority(c,x.state_dir,x.floor_dir)
        if x.action=="init":a.initialize()
        if x.action=="serve":
            with listener(a,Path(x.ca),Path(x.cert),Path(x.key)) as s:print("READY",flush=True);s.serve_forever()
        if x.action=="report":atomic(Path(x.output),report(a,x.sign_dir),True)
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as e:
        print("blocked: "+str(e),file=sys.stderr);sys.exit(3)

if __name__=="__main__":main()
