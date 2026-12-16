"""Phase 17A-B local read-only administrative control centre.

Loopback HTTP and browser Basic authentication only; no remote deployment,
session cookies, write operations, broker access or research admission.
"""
import argparse
import base64
import binascii
from getpass import getpass
from collections import deque
import hashlib
import hmac
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import stat
import time
from .experiment_registry import canonical,digest
from .phase16_report import verify as verify_paper
from .point_in_time_fixture import AUTHORITY
from . import control_read_models,control_views

CLASS="PHASE17_LOCAL_READ_ONLY_CONTROL_CENTRE"
ROLES=("viewer","auditor","administrator")
ROUTES={"/":("Overview",ROLES),"/intelligence":("Intelligence",ROLES[1:]),
        "/research":("Research",ROLES[1:]),"/portfolio":("Portfolio and risk",ROLES),
        "/operations":("Operations",ROLES[1:]),"/administration":("Administration",ROLES[2:])}
ITERATIONS=600000
AUDIT_LIMIT=256
CSP="default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
STYLE="""*{box-sizing:border-box}body{margin:0;font:16px/1.55 system-ui,sans-serif;background:#f3f5f8;color:#142136}
header{background:#102238;color:#fff;padding:1.1rem 2rem}header p{margin:.25rem 0}header strong{font-size:1.25rem}
nav{display:flex;gap:.6rem;flex-wrap:wrap;background:#fff;padding:.85rem 2rem;border-bottom:1px solid #ccd5df}
nav a{padding:.5rem .75rem;color:#173e66;text-decoration:none;border-radius:.3rem}nav a[aria-current=page]{background:#173e66;color:#fff}
main{max-width:1140px;margin:auto;padding:1.5rem 2rem}h1{font-size:1.8rem;margin:0 0 .5rem}h2{font-size:1.15rem}
.notice{border:1px solid #b08a39;border-left:4px solid #92640b;background:#fff9e9;padding:1rem;margin:1rem 0}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:1rem;margin:1rem 0}.metric{background:white;border:1px solid #ccd5df;border-radius:.45rem;padding:1rem}
.metric strong{display:block;font-size:1.8rem;color:#102238}.metric span{display:block;color:#36485d}
section{min-width:0;overflow-wrap:anywhere;background:white;border:1px solid #ccd5df;border-radius:.45rem;padding:1rem;margin:1rem 0}
dl{display:grid;grid-template-columns:minmax(120px,1fr) 2fr;gap:.5rem}dt{font-weight:600}dd{margin:0;overflow-wrap:anywhere}
footer{max-width:1140px;margin:auto;padding:1rem 2rem;color:#36485d}a:focus-visible{outline:3px solid #ba6900;outline-offset:3px}
.skip{position:absolute;left:-10000px}.skip:focus{left:1rem;top:1rem;background:white;padding:.5rem;z-index:2}
table{border-collapse:collapse;width:100%;font-size:.9rem}caption{text-align:left;font-weight:600;margin:.5rem 0}th,td{padding:.55rem;text-align:left;border-bottom:1px solid #ccd5df;overflow-wrap:anywhere}th{background:#f3f5f8}.table-scroll{overflow-x:auto;max-width:100%}.table-scroll:focus-visible{outline:3px solid #ba6900}\n@media(max-width:600px){header,nav,main,footer{padding:1rem}dl{display:block}dd{margin-bottom:.8rem}}
"""

def require(ok,message):
    if not ok:raise ValueError(message)

def password_bytes(password):
    require(type(password) is str,"password required")
    raw=password.encode("utf-8")
    require(16<=len(raw)<=128 and not any(ord(c)<32 or ord(c)==127 for c in password),
            "password must be 16–128 UTF-8 bytes without control characters")
    return raw

def derive(raw,salt):
    return hashlib.pbkdf2_hmac("sha256",raw,salt,ITERATIONS).hex()

def credential_record(passwords):
    require(type(passwords) is dict and set(passwords)==set(ROLES),"exact role inventory required")
    raw={role:password_bytes(passwords[role]) for role in ROLES}
    require(len(set(raw.values()))==len(ROLES),"distinct passwords required")
    users={}
    for role in ROLES:
        salt=secrets.token_bytes(16)
        users[role]={"salt":salt.hex(),"verifier":derive(raw[role],salt)}
    return {"schema":1,"algorithm":"pbkdf2-hmac-sha256","iterations":ITERATIONS,"users":users}

def check_credentials(row):
    require(type(row) is dict and set(row)=={"schema","algorithm","iterations","users"}
            and type(row["schema"]) is int and row["schema"]==1
            and row["algorithm"]=="pbkdf2-hmac-sha256" and type(row["iterations"]) is int
            and row["iterations"]==ITERATIONS,"credential format mismatch")
    users=row["users"]
    require(type(users) is dict and set(users)==set(ROLES),"role inventory mismatch")
    for record in users.values():
        require(type(record) is dict and set(record)=={"salt","verifier"},"invalid verifier")
        require(all(type(record[k]) is str and re.fullmatch("[0-9a-f]{"+str(n)+"}",record[k])
                    for k,n in (("salt",32),("verifier",64))),"invalid verifier encoding")
    require(len({r["salt"] for r in users.values()})==len(ROLES),"duplicate credential salt")
    return row

def provision(path,passwords):
    row=credential_record(passwords)
    flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL
    fd=os.open(path,flags,0o600)
    with os.fdopen(fd,"w",encoding="utf-8") as f:
        f.write(canonical(row)+"\n");f.flush();os.fsync(f.fileno())

def load_credentials(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid()
                and stat.S_IMODE(st.st_mode)==0o600 and st.st_size<=4096,
                "private owner-only credential file required")
        raw=f.read(4097)
    require(len(raw)<=4096,"credential file too large")
    row=json.loads(raw)
    require(raw==(canonical(row)+"\n").encode(),"noncanonical credential file")
    return check_credentials(row)

def authenticate(header,credentials):
    # Fixed-cost derivation for syntactically valid known and unknown users.
    if type(header) is not str or len(header)>512 or not header.startswith("Basic "):return None
    try:
        data=base64.b64decode(header[6:],validate=True).decode("utf-8")
        user,password=data.split(":",1)
        raw=password_bytes(password)
    except (ValueError,UnicodeError,binascii.Error):return None
    known=user in credentials["users"]
    record=credentials["users"].get(user,credentials["users"]["viewer"])
    actual=derive(raw,bytes.fromhex(record["salt"]))
    matched=hmac.compare_digest(actual,record["verifier"])
    return user if known and matched else None

def verified_overview(root,pin):
    r=verify_paper(root,pin)
    require(r["status"]=="VERIFIED_RETAINED_PAPER_EVIDENCE_ONLY","paper evidence not verified")
    for k,v in AUTHORITY.items():
        require(type(r.get(k)) is type(v) and r[k]==v,"authority mismatch")
    return {"classification":CLASS,"snapshot_status":"VERIFIED_AT_STARTUP",
            "packet_sha256":r["packet_sha256"],"file_sha256":r["file_sha256"],
            "overview":r["overview"],**AUTHORITY}

def metric(label,value):
    return '<div class="metric"><strong>'+escape(str(value))+'</strong><span>'+escape(label)+'</span></div>'

def render(route,role,snapshot,audit=None):
    title=ROUTES[route][0]
    nav="".join('<a href="'+path+'"'+(' aria-current="page"' if route==path else '')+'>'+escape(label)+'</a>'
                for path,(label,roles) in ROUTES.items() if role in roles)
    content=""
    if route=="/":
        o=snapshot["overview"]
        content='<div class="metrics">'+''.join(metric(label,o[k]) for label,k in (
            ("Allocation scenarios","allocation_scenarios"),("Allocation vetoes","allocation_vetoes"),
            ("Simulated fills","nominal_simulated_fills"),("Verified recovery copies","verified_recovery_copies")) )+'</div>'
        content+='<section><h2>Retained evidence</h2><dl><dt>Status</dt><dd>Verified at startup</dd><dt>Packet digest</dt><dd>'+escape(snapshot["packet_sha256"])+'</dd></dl><p>Not a live feed. Restart with a new trusted packet pin to load another snapshot.</p></section>'
    elif route=="/intelligence" and "intelligence" in snapshot:
        content=control_views.intelligence(snapshot)
    elif route=="/research" and "research" in snapshot:
        content=control_views.research(snapshot)
    elif route=="/portfolio" and "portfolio" in snapshot:
        content=control_views.portfolio(snapshot)
    elif route=="/operations":
        content=control_views.operations(snapshot,audit or {"retained":0,"total":0,"events":[]})
    elif route=="/administration":
        content=control_views.administration(ROUTES,ROLES)
    elif route=="/portfolio":
        o=snapshot["overview"]
        content='<div class="metrics">'+metric("Simulated order transitions",o["nominal_order_transitions"])+metric("Shutdown scenarios",o["shutdown_cases"])+'</div>'
        content+='<section><h2>Fixture shutdown outcomes</h2><dl>'+''.join('<dt>'+escape(k)+'</dt><dd>'+escape(v)+'</dd>' for k,v in sorted(o["shutdown_reasons"].items()))+'</dl></section>'
    else:
        notes={"/intelligence":"Detailed agent read models are scheduled for Phase 17C.",
               "/research":"Research evidence views are scheduled for Phase 17D. Admission remains blocked.",
               "/operations":"Operational audit views are scheduled for Phase 17F.",
               "/administration":"Roles are provisioned offline. No account or execution mutations are exposed."}
        content='<section><h2>Module status</h2><p>'+escape(notes[route])+'</p></section>'
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>'+escape(title)+' | QuantEdge AI</title><link rel="stylesheet" href="/style.css"></head><body>'
            '<a class="skip" href="#main">Skip to main content</a><header><strong>QuantEdge AI</strong><p>Intelligence control centre · '+escape(role)+'</p></header>'
            '<nav aria-label="Primary">'+nav+'</nav><main id="main" tabindex="-1"><h1>'+escape(title)+'</h1>'
            '<div class="notice"><strong>Offline fixture mode — admissions blocked</strong><p>No actual capital, real orders, model calls or economic evaluations.</p></div>'
            +content+'</main><footer>Local read-only engineering interface · Phase 17A–G</footer></body></html>').encode("utf-8")

class LocalServer(HTTPServer):
    allow_reuse_address=False
    def __init__(self,port,credentials,snapshot):
        require(type(port) is int and 0<=port<=65535,"invalid loopback port")
        self.credentials=check_credentials(credentials);self.snapshot=snapshot
        self.failures=[];self.audit=deque(maxlen=AUDIT_LIMIT);self.audit_total=0
        super().__init__(("127.0.0.1",port),Handler)
    def record(self,method,path,role,status):
        self.audit_total+=1
        self.audit.append({"sequence":self.audit_total,
                           "method":method if method in ("GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS","CONNECT","TRACE") else "OTHER",
                           "route":path if path in ROUTES or path=="/style.css" else "UNRECOGNIZED",
                           "role":role if role in ROLES else "UNAUTHENTICATED",
                           "status":status})
    def audit_view(self):
        return {"retained":len(self.audit),"total":self.audit_total,"events":list(self.audit)}
    def get_request(self):
        conn,address=super().get_request();conn.settimeout(3);return conn,address
    def limited(self):
        now=time.monotonic();self.failures=[t for t in self.failures if now-t<60]
        return len(self.failures)>=12
    def failure(self):
        self.failures.append(time.monotonic())

class Handler(BaseHTTPRequestHandler):
    server_version="QuantEdgeLocal"
    sys_version=""
    def log_message(self,*args):pass
    def reply(self,status,body=b"",kind="text/plain; charset=utf-8",challenge=False):
        self.server.record(getattr(self,"command",None),getattr(self,"path",None),getattr(self,"authenticated_role",None),status)
        self.send_reply(status,body,kind,challenge)
    def send_reply(self,status,body,kind,challenge):
        self.send_response(status)
        self.send_header("Content-Type",kind);self.send_header("Content-Length",str(len(body)))
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Security-Policy",CSP)
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Connection","close")
        if challenge:self.send_header("WWW-Authenticate",'Basic realm="QuantEdge local", charset="UTF-8"')
        self.end_headers()
        self.close_connection=True
        if self.command!="HEAD":self.wfile.write(body)
    def valid_request(self):
        hosts=self.headers.get_all("Host") or []
        port=self.server.server_port
        return (hosts==["127.0.0.1:"+str(port)] or hosts==["localhost:"+str(port)]) and (
            not self.headers.get_all("Origin") and self.headers.get("Sec-Fetch-Site") not in ("cross-site","same-site")
            and not self.headers.get_all("Transfer-Encoding")
            and self.headers.get_all("Content-Length") in (None,["0"]))
    def do_GET(self):
        self.authenticated_role=None
        if not self.valid_request():self.reply(403,b"Request denied");return
        if self.server.limited():self.reply(429,b"Authentication temporarily limited");return
        headers=self.headers.get_all("Authorization") or []
        role=authenticate(headers[0],self.server.credentials) if len(headers)==1 else None
        if role is None:
            if headers:self.server.failure()
            self.reply(401,b"Authentication required",challenge=True);return
        self.authenticated_role=role
        if self.path=="/style.css":
            self.reply(200,STYLE.encode(),"text/css; charset=utf-8");return
        if self.path not in ROUTES:self.reply(404,b"Not found");return
        if role not in ROUTES[self.path][1]:self.reply(403,b"Role denied");return
        self.reply(200,render(self.path,role,self.server.snapshot,self.server.audit_view()),"text/html; charset=utf-8")
    def do_HEAD(self):self.do_GET()
    def deny_method(self):self.reply(405,b"Read-only interface")
    do_POST=do_PUT=do_PATCH=do_DELETE=do_OPTIONS=do_CONNECT=do_TRACE=deny_method
    def send_error(self,code,message=None,explain=None):
        self.reply(code,b"Request denied")

def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest="action",required=True)
    a=sub.add_parser("provision");a.add_argument("credentials",type=Path)
    a=sub.add_parser("serve");a.add_argument("--credentials",type=Path,required=True)
    a.add_argument("--bundle",type=Path,required=True);a.add_argument("--sha256",required=True)
    a.add_argument("--research-packet",type=Path);a.add_argument("--research-sha256")
    a.add_argument("--port",type=int,default=8765)
    args=parser.parse_args()
    if args.action=="provision":
        passwords={}
        for role in ROLES:
            password=getpass(role+" password: ")
            require(password==getpass("Confirm "+role+" password: "),"password confirmation mismatch")
            passwords[role]=password
        provision(args.credentials,passwords)
    else:
        credentials=load_credentials(args.credentials)
        require((args.research_packet is None)==(args.research_sha256 is None),"research packet and pin must be supplied together")
        snapshot=(control_read_models.load(args.bundle,args.sha256,args.research_packet,args.research_sha256)
                  if args.research_packet is not None else verified_overview(args.bundle,args.sha256))
        with LocalServer(args.port,credentials,snapshot) as server:
            print("Local read-only dashboard: http://127.0.0.1:"+str(server.server_port),flush=True)
            try:server.serve_forever()
            except KeyboardInterrupt:pass

if __name__=="__main__":main()
