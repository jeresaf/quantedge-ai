"""Actual loopback TLS handshake and certificate rotation experiment."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
from .d13_mtls_reservation import server_context,client_context,fingerprint,serve,exchange
from .d13_local_broker import request,POLICY
from quantedge import provider_monetary as money
from quantedge.experiment_registry import canonical

def require(ok,message):
    if not ok: raise RuntimeError(message)

def openssl(*args):
    r=subprocess.run(["openssl",*map(str,args)],capture_output=True,timeout=15)
    require(r.returncode==0,"disposable certificate generation failed")

def ca(root,name):
    key=root/(name+".key");cert=root/(name+".pem")
    openssl("req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-nodes",
            "-keyout",key,"-out",cert,"-days","1","-subj","/CN="+name,
            "-addext","basicConstraints=critical,CA:TRUE",
            "-addext","keyUsage=critical,keyCertSign,cRLSign")
    return cert,key

def leaf(root,name,issuer,server=False):
    key=root/(name+".key");cert=root/(name+".pem");csr=root/(name+".csr");ext=root/(name+".ext")
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                   +"extendedKeyUsage="+("serverAuth\nsubjectAltName=DNS:localhost\n" if server else "clientAuth\n"))
    openssl("req","-new","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-nodes",
            "-keyout",key,"-out",csr,"-subj","/CN="+name)
    openssl("x509","-req","-in",csr,"-CA",issuer[0],"-CAkey",issuer[1],
            "-set_serial",str({"server":1,"worker-old":2,"worker-new":3,"other":4,"foreign":5}[name]),
            "-out",cert,"-days","1","-extfile",ext)
    return cert,key

def qualification():
    with TemporaryDirectory(prefix="qe-mtls-") as tmp:
        root=Path(tmp)
        trust=ca(root,"fixture-root")
        foreign=ca(root,"foreign-root")
        server=leaf(root,"server",trust,True)
        old=leaf(root,"worker-old",trust)
        new=leaf(root,"worker-new",trust)
        other=leaf(root,"other",trust)
        stranger=leaf(root,"foreign",foreign)
        ctx=server_context(*server,trust[0])
        clients={name:client_context(trust[0],*pair) for name,pair in
                 (("old",old),("new",new),("other",other),("foreign",stranger))}
        clients["anonymous"]=client_context(trust[0])
        private=root/"private";private.mkdir(mode=0o700)
        ledger=private/"money.db";money.create(ledger,"race")
        initial=money.snapshot(ledger,POLICY["sha256"])
        def batch(pin,cases):
            with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
                listener.bind(("127.0.0.1",0));listener.listen(8)
                port=listener.getsockname()[1]
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future=pool.submit(serve,listener,ctx,ledger,pin,len(cases))
                    replies=[]
                    for name,req,hostname in cases:
                        try:
                            raw=exchange(port,clients[name],canonical(req).encode(),hostname)
                            replies.append(json.loads(raw) if raw else {"status":"TLS_DENIED"})
                        except (ssl.SSLError,ConnectionError):
                            replies.append({"status":"TLS_DENIED"})
                    return replies,future.result(timeout=15)
        def case(name,task="fixture-a",hostname="localhost",**changes):
            return name,dict(request(task),**changes),hostname
        replies,stats=batch(fingerprint(old[0]),[
            case("anonymous"),case("foreign"),case("old",hostname="wrong.invalid"),
            case("other"),case("new"),case("old",operation="resolve_secret")])
        require([x["status"] for x in replies]==["TLS_DENIED"]*3+["DENIED"]*3,"identity rejection mismatch")
        require(stats["tls_denied"]==3 and stats["pin_denied"]==2 and stats["request_denied"]==1
                and stats["reserved"]==0,"negative transport accounting mismatch")
        require(money.snapshot(ledger,POLICY["sha256"])==initial,"denials changed ledger")
        replies,stats=batch(fingerprint(old[0]),[case("old")])
        require(replies[0]["status"]=="RESERVED_FIXTURE_ONLY" and stats["reserved"]==1,"valid client rejected")
        # A new trusted listener pins the replacement certificate; old certificate
        # remains CA-valid but loses application authorization. No real vault.
        replies,stats=batch(fingerprint(new[0]),[case("old","fixture-b"),case("new","fixture-a"),
                                                case("new","fixture-b"),case("new","fixture-c")])
        require([x["status"] for x in replies]==["DENIED","DENIED","RESERVED_FIXTURE_ONLY","DENIED"]
                and stats["pin_denied"]==1 and stats["request_denied"]==2 and stats["reserved"]==1,
                "rotation/replay/cap mismatch")
        final=money.snapshot(ledger,POLICY["sha256"])
        require(final["encumbered_micros"]==30000 and len(final["events"])==2,
                "transport ledger bound mismatch")
        return {"classification":"LOOPBACK_MTLS_CERTIFICATE_AND_RESERVATION_EXPERIMENT_ONLY",
                "tls_version":"TLSv1.3","client_ca_validation":True,"server_hostname_validation":True,
                "client_certificate_pin":True,"handshake_denials":3,"unapproved_valid_certificate_denials":2,
                "forbidden_operation_denials":1,"old_certificate_after_rotation_denied":True,
                "duplicate_denied":True,"exhaustion_denied":True,"reservations":2,
                "fixture_encumbered_micros":30000,"fixture_cap_micros":30000,
                "transport":"127.0.0.1_ONLY","provider_transport":"NOT_IMPLEMENTED",
                "production_workload_identity":"UNVERIFIED","provider_revocation":"UNVERIFIED",
                "provider_connected":False,"credential_loaded":False,"disposable_tls_keys_used":True,
                "actual_api_spend":0,"model_calls":0,"economic_evaluations":0,"real_orders":0,
                "research_admission":False,"production_admission":False,"release_authorized":False,
                "holdout_release_authorized":False,"promotion":"BLOCKED"}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();r=qualification()
    with a.output.open("x") as f:json.dump(r,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps(r,sort_keys=True))
