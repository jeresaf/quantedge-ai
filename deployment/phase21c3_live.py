"""Real loopback TLS listener + durable credential rotation qualification.

Separate issuer, listener and interruption processes share one OS identity.
Backend token digests in this local harness are synthetic, not OpenBao tokens.
"""
import argparse
import hashlib
import os
from pathlib import Path
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager

from deployment import phase21b_boundary as b
from deployment import phase21b_renewal as ca
from deployment import phase21c3_gate as g

MODULE="deployment.phase21c3_live"
ENV={"PATH":"/usr/bin:/bin","LANG":"C","PYTHONDONTWRITEBYTECODE":"1"}
CASES=("initial_live_gateway_allowed","same_ca_wrong_leaf_denied","not_due_no_rotation",
       "scheduled_lock_child_abrupt_exit","locked_live_request_denied","locked_listener_restart_denied",
       "replacement_before_commit_denied","signed_crl_retires_old_leaf",
       "revoked_marker_child_abrupt_exit","revoked_stage_live_denial","validated_stage_live_denial",
       "failed_install_keeps_locked","forward_only_activation","replacement_live_allowed",
       "retired_leaf_live_denied","untrusted_bundle_fails_closed","restored_exact_bundle_allowed",
       "restart_after_complete_rotation_allowed","duplicate_activation_denied")

def require(ok,msg):b.require(ok,msg)

def isolated():
    require({line.split(":",1)[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]}=={"lo"},"fresh loopback-only namespace required")
    require(not any(line.split()[1]=="00000000" for line in Path("/proc/net/route").read_text().splitlines()[1:] if line.split()),"default route forbidden")

def listener(root):
    isolated();root=Path(root);gate=g.Gate(root/"gate")
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1",0));server.listen(8)
        print(server.getsockname()[1],flush=True)
        while True:
            conn,_=server.accept()
            with conn:
                conn.settimeout(3)
                try:
                    with gate.admission() as active:
                        if active is None:continue
                        crl=(root/"current.crl").read_bytes()
                        bundle=(root/"trust.pem").read_bytes()
                        require(b.sha(crl)==active["crl_digest"] and bundle==(root/"ca"/"ca.pem").read_bytes()+crl,
                                "untrusted CRL bundle")
                        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                        ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
                        ctx.load_cert_chain(root/"server.pem",root/"server.key")
                        ctx.load_verify_locations(cafile=str(root/"trust.pem"));ctx.verify_mode=ssl.CERT_REQUIRED
                        ctx.verify_flags|=ssl.VERIFY_CRL_CHECK_LEAF
                        require(ctx.cert_store_stats()["crl"]==1,"CRL required")
                        with ctx.wrap_socket(conn,server_side=True) as tls:
                            require(b.sha(tls.getpeercert(binary_form=True))==active["front_pin"],"wrong leaf pin")
                            tls.sendall(b"QE21C3-ACTIVE\n")
                except (OSError,ValueError,KeyError,TypeError):pass

@contextmanager
def serving(root):
    p=subprocess.Popen([sys.executable,"-B","-m",MODULE,"listener","--root",str(root)],
                       env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        require(bool(select.select([p.stdout],[],[],8)[0]),"listener startup timeout")
        line=p.stdout.readline(32).strip();require(line.isdigit() and p.poll() is None,"listener startup failed")
        yield p,int(line)
    finally:
        p.terminate()
        try:p.communicate(timeout=5)
        except subprocess.TimeoutExpired:p.kill();p.communicate(timeout=5)

def request(root,active_server,leaf):
    p,port=active_server;require(p.poll() is None,"TLS listener exited")
    ctx=ssl.create_default_context(cafile=str(root/"server.pem"))
    ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(str(leaf),str(leaf.with_suffix(".key")))
    try:
        with socket.create_connection(("127.0.0.1",port),timeout=3) as s:
            with ctx.wrap_socket(s,server_hostname="127.0.0.1") as tls:
                result=tls.recv(64)
    except (ssl.SSLError,ConnectionResetError,BrokenPipeError):result=b""
    require(p.poll() is None,"listener crashed during request")
    return result==b"QE21C3-ACTIVE\n"

def abrupt(root,stage):
    p=subprocess.run([sys.executable,"-B","-m","deployment.phase21c3_gate","interrupt",
                      "--root",str(root),"--stage",stage],env=ENV,capture_output=True,timeout=10)
    require(p.returncode==97,"interruption child did not exit at durable stage")

def qualify(commit):
    b.candidate(commit);isolated();passed=[]
    def check(name,result):
        require(result,"qualification failed: "+name);passed.append(name)
    with tempfile.TemporaryDirectory(prefix="qe21c3-live-") as rt:
        root=Path(rt);now=int(time.time());issuer=ca.Controller.create(root/"ca",now);s=issuer.read()
        old=s["active"]["gateway"];old_cert=root/"ca"/(old["name"]+".pem")
        auditor=root/"ca"/(s["active"]["auditor"]["name"]+".pem")
        ca.openssl("req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-nodes",
                   "-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1",
                   "-days","1","-keyout",root/"server.key","-out",root/"server.pem")
        (root/"server.key").chmod(0o600)
        def publish(crl):
            raw=(issuer.root/crl["name"]).read_bytes()
            ca.atomic(root/"current.crl",raw);ca.atomic(root/"trust.pem",(issuer.root/"ca.pem").read_bytes()+raw)
        publish(s["crl"])
        def bind(leaf,crl,gen):
            return {"front_pin":leaf["pin"],"backend_pin":b.sha(("synthetic-backend-"+str(gen)).encode()),
                    "token_digest":b.sha(("synthetic-token-"+str(gen)).encode()),"crl_digest":crl["sha256"],
                    "cert_expires":leaf["expires"],"crl_expires":crl["expires"],"token_expires":leaf["expires"]}
        gate=g.Gate.create(root/"gate",bind(old,s["crl"],1))
        with serving(root) as live:
            check("initial_live_gateway_allowed",request(root,live,old_cert))
            check("same_ca_wrong_leaf_denied",not request(root,live,auditor))
            check("not_due_no_rotation",not gate.begin_due(0))
            abrupt(gate.root,"begin");check("scheduled_lock_child_abrupt_exit",gate.snapshot()["phase"]=="LOCKED")
            check("locked_live_request_denied",not request(root,live,old_cert))
        with serving(root) as live:
            check("locked_listener_restart_denied",not request(root,live,old_cert))
            new=issuer.issue("gateway",2,int(time.time()));new_cert=issuer.root/(new["name"]+".pem")
            next_plan={"front_pin":new["pin"],"backend_pin":b.sha(b"synthetic-backend-2"),"token_digest":b.sha(b"synthetic-token-2")}
            gate.issue(next_plan)
            check("replacement_before_commit_denied",not request(root,live,new_cert))
            ca.openssl("ca","-batch","-config",issuer.config,"-revoke",old_cert,"-crl_reason","superseded")
            crl=issuer.crl(2,int(time.time()))
            result=issuer.verify_result(old_cert,issuer.root/crl["name"],int(time.time()))
            check("signed_crl_retires_old_leaf",result.returncode!=0 and b"error 23 " in result.stderr and
                  issuer.verify_cert(new_cert,issuer.root/crl["name"],int(time.time())))
            abrupt(gate.root,"revoked")
            check("revoked_marker_child_abrupt_exit",gate.snapshot()["phase"]=="REVOKED")
            check("revoked_stage_live_denial",not request(root,live,new_cert) and not request(root,live,old_cert))
            gate.validate(bind(new,crl,2))
            check("validated_stage_live_denial",not request(root,live,new_cert))
            def failed(_):raise RuntimeError("injected install interruption")
            try:gate.activate(failed)
            except RuntimeError:pass
            else:raise ValueError("failed activation accepted")
            check("failed_install_keeps_locked",gate.snapshot()["phase"]=="VALIDATED" and not request(root,live,new_cert))
            gate.activate(lambda _:publish(crl))
            check("forward_only_activation",gate.snapshot()["generation"]==2 and gate.snapshot()["active"]["front_pin"]==new["pin"])
            check("replacement_live_allowed",request(root,live,new_cert))
            check("retired_leaf_live_denied",not request(root,live,old_cert))
            trust=(root/"trust.pem").read_bytes();ca.atomic(root/"trust.pem",trust+b"tampered")
            check("untrusted_bundle_fails_closed",not request(root,live,new_cert))
            ca.atomic(root/"trust.pem",trust)
            check("restored_exact_bundle_allowed",request(root,live,new_cert))
        with serving(root) as live:
            check("restart_after_complete_rotation_allowed",request(root,live,new_cert) and not request(root,live,old_cert))
            try:gate.activate(lambda _:None)
            except ValueError:passed.append("duplicate_activation_denied")
            else:raise ValueError("duplicate activation accepted")
    require(tuple(passed)==CASES,"case inventory mismatch")
    return b.seal({"classification":"PHASE21C3_LIVE_LOOPBACK_TLS_ROTATION_FIXTURE_ONLY","candidate_commit":commit,
                   "case_count":len(passed),"cases":passed,"actual_tls13_mtls":True,"actual_signed_crl":True,
                   "actual_abrupt_child_exits":2,"actual_listener_restarts":2,"same_uid":True,
                   "actual_openbao_token_revocation":False,"synthetic_backend_token_only":True,
                   "production_scheduler_deployed":False,"independent_execution_attestation":False,
                   "source_sha256":b.sha(Path(__file__).read_bytes()),"gate_sha256":b.sha(Path(g.__file__).read_bytes()),**b.AUTHORITY})

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("action",choices=("qualify","listener","admit"))
    ap.add_argument("--commit");ap.add_argument("--root",type=Path);ap.add_argument("--output",type=Path)
    a=ap.parse_args()
    if a.action=="admit":ap.exit(3,"DENIED: no operational authority\n")
    if a.action=="listener":listener(a.root);return
    require(a.output is not None and not a.output.exists(),"fresh output path required")
    b.new_loopback_namespace()
    r=qualify(a.commit);b.write_new(a.output,b.encoded(r));print(b.canonical(r).decode())

if __name__=="__main__":main()
