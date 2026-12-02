"""Loopback-only, read-only monitoring dashboard for verified offline snapshots."""
from contextlib import closing
from datetime import datetime,timezone
from decimal import Decimal as D
from pathlib import Path
from http.server import BaseHTTPRequestHandler,HTTPServer
import argparse
import json
import os
import tempfile
from .experiment_registry import canonical,digest
from .portfolio import PortfolioPolicy
from .portfolio_journal import PortfolioJournal
from .feed_health import feed_health

MAX_SNAPSHOT=2*1024*1024

def snapshot(journal,*,research=(),strategies=(),feeds=None):
    """Capture verified journal state, not credentials or an executable command."""
    retained=journal.inspect()
    if retained["state"]["mode"]!="PAPER": raise ValueError("paper snapshot required")
    payload={"schema":1,"classification":"OFFLINE_MONITORING_ONLY","captured_at":datetime.now(timezone.utc).isoformat(),
             "portfolio":retained["state"],"journal_head":retained["head"],"journal_events":retained["events"],
             "recent_fills":retained["fills"][-100:],"research":list(research),"strategies":list(strategies),
             "feeds":feeds if feeds is not None else {"status":"NOT_CONFIGURED"},
             "promotion":"BLOCKED","execution_authorized":False}
    envelope={"payload":payload,"sha256":digest(payload)}
    return envelope

def publish(path,envelope):
    path=Path(path);data=canonical(envelope).encode()
    if len(data)>MAX_SNAPSHOT: raise ValueError("snapshot too large")
    validate(envelope)
    path.parent.mkdir(parents=True,exist_ok=True)
    if path.is_symlink(): raise ValueError("unsafe snapshot path")
    with tempfile.TemporaryDirectory(dir=path.parent) as temp:
        stage=Path(temp)/"snapshot.json";stage.write_bytes(data);os.replace(stage,path)

def validate(obj):
    if type(obj) is not dict or set(obj)!={"payload","sha256"} or digest(obj["payload"])!=obj["sha256"]:
        raise ValueError("snapshot custody mismatch")
    p=obj["payload"]
    if p["schema"]!=1 or p["classification"]!="OFFLINE_MONITORING_ONLY" or p["portfolio"]["mode"]!="PAPER" or p["promotion"]!="BLOCKED" or p["execution_authorized"] is not False:
        raise ValueError("invalid snapshot authority")
    return p

def load(path):
    path=Path(path)
    if path.is_symlink() or not path.is_file(): raise ValueError("snapshot missing or unsafe")
    with path.open("rb") as f: data=f.read(MAX_SNAPSHOT+1)
    if len(data)>MAX_SNAPSHOT: raise ValueError("snapshot too large")
    return validate(json.loads(data))

def handler(path):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def send(self,status,body,kind):
            self.send_response(status)
            self.send_header("Content-Type",kind)
            self.send_header("Content-Length",str(len(body)))
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("X-Frame-Options","DENY")
            self.send_header("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
            self.end_headers();self.wfile.write(body)
        def json(self,status,obj):
            self.send(status,canonical(obj).encode(),"application/json; charset=utf-8")
        def host_ok(self):
            return self.headers.get_all("Host")==["127.0.0.1:"+str(self.server.server_port)]
        def do_GET(self):
            if not self.host_ok():
                return self.json(403,{"error":"LOOPBACK_HOST_REQUIRED"})
            assets={"/":("dashboard.html","text/html; charset=utf-8"),"/dashboard.css":("dashboard.css","text/css; charset=utf-8"),
                    "/dashboard.js":("dashboard.js","text/javascript; charset=utf-8")}
            if self.path in assets:
                name,kind=assets[self.path]
                return self.send(200,(Path(__file__).parent/"ui"/name).read_bytes(),kind)
            if self.path not in ("/api/status","/api/portfolio","/api/research","/api/strategies","/api/feeds"):
                return self.json(404,{"error":"NOT_FOUND"})
            try: p=load(path)
            except (OSError,ValueError,TypeError,KeyError,AttributeError):
                return self.json(503,{"status":"BLOCKED","error":"SNAPSHOT_UNAVAILABLE","execution_authorized":False})
            if self.path=="/api/status": return self.json(200,p)
            key=self.path.split("/")[-1]
            return self.json(200,{"captured_at":p["captured_at"],"classification":p["classification"],"data":p[key],
                                  "execution_authorized":False,"promotion":"BLOCKED"})
        def do_POST(self): self.json(405,{"error":"READ_ONLY"})
        do_PUT=do_DELETE=do_PATCH=do_POST
    return Handler

def server(path,port=8765):
    return HTTPServer(("127.0.0.1",port),handler(path))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    export=sub.add_parser("export");export.add_argument("journal",type=Path);export.add_argument("snapshot",type=Path)
    export.add_argument("--interval",default="1h");export.add_argument("--feed-journal",type=Path)
    serve=sub.add_parser("serve");serve.add_argument("snapshot",type=Path);serve.add_argument("--port",type=int,default=8765)
    a=p.parse_args()
    if a.action=="export":
        if not a.journal.is_file() or a.journal.is_symlink(): p.error("existing portfolio journal required")
        j=PortfolioJournal.read_existing(a.journal,PortfolioPolicy(interval=a.interval))
        feeds=feed_health(a.feed_journal,a.interval,datetime.now(timezone.utc)) if a.feed_journal else None
        publish(a.snapshot,snapshot(j,feeds=feeds))
    else:
        with server(a.snapshot,a.port) as http:
            print("Read-only dashboard: http://127.0.0.1:"+str(http.server_port),flush=True)
            http.serve_forever()
if __name__=="__main__":
    main()
