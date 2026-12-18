"""Actual isolated TLS/CRL cutover against C4 signed audit services.

Distinct-mode workers run as numeric producer/reader/sink/witness identities.
Local mode uses loopback TCP for the audit RPC. Backend token hashes synthetic.
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import signal
import socket
import ssl
import subprocess
import tempfile

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21b_renewal as ca
from deployment import phase21c3_gate as g
from deployment import phase21c4_audit as audit
from deployment import phase21c4_qualification as q4
from deployment import phase21c4_transfer as transfer
from deployment import phase21c5_events as events
from deployment.phase21c5_gate import AuditGate

MODULE = "deployment.phase21c5_qualification"
require = b.require
BASE_CASES = (
    "missing_genesis_audit_denies_live_tls", "signed_genesis_allows_initial_leaf", "wrong_leaf_denied",
    "active_witness_outage_denies_live_tls", "witness_restart_restores_exact_generation",
    "active_sink_outage_denies_live_tls", "sink_restart_restores_exact_generation",
    "not_due_no_signed_rotation", "abrupt_lock_before_intent", "locked_no_intent_denies_live_tls",
    "issuance_without_intent_denied", "partial_intent_abrupt_exit", "partial_intent_denies_live_tls",
    "intent_exact_once_reconciled", "replacement_signed_crl_verified", "validated_stage_denies_both_leaves",
    "audit_outage_prevents_install", "witness_commit_abrupt_exit", "audit_committed_gate_still_locked",
    "install_abrupt_exit", "installed_but_unpublished_denies_both_leaves", "listener_restart_still_locked",
    "explicit_forward_recovery_exact_once", "replacement_live_tls_allowed", "retired_leaf_tls_denied",
    "stale_gate_generation_denied", "exact_gate_restored", "wrong_external_trust_pin_denied",
    "active_audit_timeout_denies_live_tls", "timeout_recovered_exact_generation",
    "public_rotation_archive_verified", "stale_signed_archive_replay_denied",
)
UID_CASES = ("reader_cannot_read_rotation_private_material", "producer_cannot_read_sink_private_keys")
SOURCES = tuple(dict.fromkeys(q4.SOURCE_PATHS + (
    "deployment/phase21c3_gate.py", "deployment/phase21c3_live.py",
    "deployment/phase21c5_events.py", "deployment/phase21c5_gate.py", "deployment/phase21c5_qualification.py")))


def source_hashes():
    root = Path(__file__).resolve().parents[1]
    return {n: b.sha((root / n).read_bytes()) for n in SOURCES}


def workspace(root):
    return root / "producer" / "rotation"


def gate(root, distinct, pin):
    return AuditGate(workspace(root) / "gate", root, distinct, pin)


def binding(leaf, crl, gen):
    return {"front_pin":leaf["pin"], "backend_pin":b.sha(("synthetic-backend-"+str(gen)).encode()),
            "token_digest":b.sha(("synthetic-token-"+str(gen)).encode()), "crl_digest":crl["sha256"],
            "cert_expires":leaf["expires"], "crl_expires":crl["expires"], "token_expires":leaf["expires"]}


def install(root, crl):
    rt = workspace(root)
    raw = (rt / "ca" / crl["name"]).read_bytes()
    require(b.sha(raw) == crl["sha256"], "CRL digest mismatch")
    ca.atomic(rt / "current.crl", raw)
    ca.atomic(rt / "trust.pem", (rt / "ca" / "ca.pem").read_bytes() + raw)


def setup(root):
    rt = workspace(root)
    rt.mkdir(mode=0o700)
    issuer = ca.Controller.create(rt / "ca", g.clock())
    s = issuer.read()
    ca.openssl("req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-nodes",
               "-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1","-days","1",
               "-keyout",rt/"server.key","-out",rt/"server.pem")
    (rt/"server.key").chmod(0o600)
    install(root,s["crl"])
    g.Gate.create(rt/"gate", binding(s["active"]["gateway"],s["crl"],1))
    return {"initial_binding_sha256": events.digest(g.Gate(rt/"gate").snapshot()["active"])}


def prepare(root, distinct, pin):
    rt = workspace(root)
    issuer = ca.Controller(rt/"ca")
    old = issuer.read()["active"]["gateway"]
    old_cert = issuer.root/(old["name"]+".pem")
    next_leaf = issuer.issue("gateway", 2, g.clock())
    plan = {k: v for k, v in binding(next_leaf, issuer.read()["crl"], 2).items() if k in g.KEYS[:3]}
    cutover = gate(root, distinct, pin)
    cutover.issue(plan)
    ca.openssl("ca","-batch","-config",issuer.config,"-revoke",old_cert,"-crl_reason","superseded")
    crl = issuer.crl(2,g.clock())
    new_cert = issuer.root/(next_leaf["name"]+".pem")
    bad = issuer.verify_result(old_cert, issuer.root/crl["name"],g.clock())
    require(bad.returncode != 0 and b"error 23 " in bad.stderr and
            issuer.verify_cert(new_cert,issuer.root/crl["name"],g.clock()), "CRL did not retire leaf")
    ca.atomic(rt/"replacement.json",b.encoded(crl))
    cutover.mark_revoked()
    new = binding(next_leaf,crl,2)
    cutover.validate(new)
    return {"replacement_binding_sha256":events.digest(new),"replacement_crl_sha256":crl["sha256"]}


def listener(root, distinct, pin):
    q4.isolated()
    rt = workspace(root)
    cutover = gate(root, distinct, pin)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1",0))
        server.listen(8)
        print(server.getsockname()[1], flush=True)
        while True:
            conn,_ = server.accept()
            with conn:
                conn.settimeout(3)
                try:
                    with cutover.admission() as active:
                        if active is None:
                            continue
                        crl = (rt/"current.crl").read_bytes()
                        bundle = (rt/"trust.pem").read_bytes()
                        require(b.sha(crl)==active["crl_digest"] and bundle==(rt/"ca"/"ca.pem").read_bytes()+crl,
                                "installed CRL mismatch")
                        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
                        ctx.load_cert_chain(rt/"server.pem",rt/"server.key")
                        ctx.load_verify_locations(cafile=str(rt/"trust.pem"))
                        ctx.verify_mode=ssl.CERT_REQUIRED
                        ctx.verify_flags|=ssl.VERIFY_CRL_CHECK_LEAF
                        require(ctx.cert_store_stats()["crl"]==1,"CRL required")
                        with ctx.wrap_socket(conn,server_side=True) as tls:
                            require(b.sha(tls.getpeercert(binary_form=True))==active["front_pin"],"wrong leaf")
                            tls.sendall(b"QE21C3-ACTIVE\n")
                except audit.ERRORS:
                    pass


def args(f, action, pin, *extra):
    return [f.root, action, "--trust-pin", pin, *(["--distinct"] if f.distinct else []), *extra]


def work(f, action, pin, *extra, expected=0):
    return f.execute("producer",MODULE,args(f,action,pin,*extra),expected=expected)


@contextmanager
def serving(f,pin):
    cmd, env = f.command("producer",MODULE,args(f,"listener",pin))
    p = subprocess.Popen(cmd,env=env,cwd=f.source,umask=0o077,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        require(bool(select.select([p.stdout],[],[],8)[0]),"listener startup timeout")
        line=p.stdout.readline(32).strip()
        require(line.isdigit() and p.poll() is None,"listener startup failed")
        if f.distinct:
            from deployment.phase21_process_isolation import identity
            identity(p.pid, f.uids["producer"])
        yield p, int(line)
    finally:
        if p.poll() is None:
            p.terminate()
        try:
            p.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.communicate(timeout=5)


def qualify(commit, distinct, archive_output):
    b.candidate(commit)
    q4.isolated()
    cases = []
    def check(name, ok=True):
        require(ok, "C5 case failed: "+name)
        cases.append(name)
    with tempfile.TemporaryDirectory(prefix="qe21c5-",dir="/tmp") as td:
        root=Path(td)
        f=q4.Fixture(root,distinct,rotation=True)
        try:
            for name in o.NAMES:
                f.start(name)
            if distinct:
                from deployment.phase21_process_isolation import identity
                for n in o.NAMES:
                    identity(f.processes[n].pid, f.uids[n])
            raw,_=audit.trust(root)
            tp=b.sha(raw)
            genesis_cp=f.checkpoint()
            f.run("producer","init-producer","--pin",genesis_cp["sha256"])
            initial=work(f,"setup",tp)
            rt=workspace(root)
            old=rt/"ca"/"gateway-1.pem"
            new=rt/"ca"/"gateway-2.pem"
            wrong=rt/"ca"/"auditor-1.pem"
            statepath=rt/"gate"/"state.json"
            original=statepath.read_bytes()
            original_crl=(rt/"current.crl").read_bytes()
            if distinct:
                spec={"files":[str(rt/"ca"/"ca.key"),str(rt/"server.key"),str(statepath)],
                      "dirs":[str(rt)],"pids":[]}
                check(UID_CASES[0],f.run("reader","probe","--request",b.canonical(spec).decode())=={"denied":True})
                spec={"files":[str(root/n/"key.pem") for n in o.NAMES],
                      "dirs":[str(root/n) for n in o.NAMES],"pids":[f.processes[n].pid for n in o.NAMES]}
                check(UID_CASES[1],f.run("producer","probe","--request",b.canonical(spec).decode())=={"denied":True})
            # TLS client requests have their own real OpenSSL contexts. Root
            # supervisor observes only disposable fixture keys; not independent custody.
            def request(server,leaf):
                process,port=server
                require(process.poll() is None,"TLS listener exited")
                ctx=ssl.create_default_context(cafile=str(rt/"server.pem"))
                ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
                ctx.load_cert_chain(str(leaf),str(leaf.with_suffix(".key")))
                try:
                    with socket.create_connection(("127.0.0.1",port),timeout=8) as sock:
                        with ctx.wrap_socket(sock,server_hostname="127.0.0.1") as tls:
                            result=tls.recv(64)
                except (ssl.SSLError,ConnectionResetError,BrokenPipeError,TimeoutError):
                    result=b""
                require(process.poll() is None,"TLS listener crashed")
                return result==b"QE21C3-ACTIVE\n"
            with serving(f,tp) as server:
                check("missing_genesis_audit_denies_live_tls",not request(server,old))
                work(f,"genesis",tp)
                cp1=f.checkpoint()
                check("signed_genesis_allows_initial_leaf",cp1["count"]==1 and request(server,old))
                check("wrong_leaf_denied",not request(server,wrong))
                old_archive,old_pin=f.pack("old",cp1["sha256"],tp)
                f.stop("witness")
                check("active_witness_outage_denies_live_tls",not request(server,old))
                f.start("witness")
                check("witness_restart_restores_exact_generation",request(server,old) and f.checkpoint()==cp1)
                f.stop("sink-b")
                check("active_sink_outage_denies_live_tls",not request(server,old))
                f.start("sink-b")
                check("sink_restart_restores_exact_generation",request(server,old) and f.checkpoint()==cp1)
                check("not_due_no_signed_rotation",work(f,"not-due",tp)=={"rotation":False} and f.checkpoint()==cp1)
                work(f,"begin",tp,"--crash","after-lock",expected=97)
                check("abrupt_lock_before_intent",f.checkpoint()==cp1)
                check("locked_no_intent_denies_live_tls",not request(server,old))
                work(f,"unaudited-issue",tp,expected=1)
                check("issuance_without_intent_denied")
                work(f,"recover-intent",tp,"--crash","after-first",expected=97)
                check("partial_intent_abrupt_exit",f.checkpoint()==cp1)
                check("partial_intent_denies_live_tls",not request(server,old))
                work(f,"recover-intent",tp)
                cp2=f.checkpoint()
                check("intent_exact_once_reconciled",cp2["count"]==2 and cp2["previous"]==cp1["sha256"])
                prepared=work(f,"prepare",tp)
                check("replacement_signed_crl_verified",prepared["replacement_crl_sha256"]!=b.sha(original_crl))
                check("validated_stage_denies_both_leaves",not request(server,old) and not request(server,new))
                f.stop("witness")
                work(f,"activate",tp,expected=1)
                check("audit_outage_prevents_install",(rt/"current.crl").read_bytes()==original_crl)
                f.start("witness")
                work(f,"activate",tp,"--crash","after-witness",expected=97)
                cp3=f.checkpoint()
                check("witness_commit_abrupt_exit",cp3["count"]==3 and cp3["previous"]==cp2["sha256"])
                check("audit_committed_gate_still_locked",not request(server,new) and (rt/"current.crl").read_bytes()==original_crl)
                work(f,"activate",tp,"--crash","after-install",expected=97)
                check("install_abrupt_exit",b.sha((rt/"current.crl").read_bytes())==prepared["replacement_crl_sha256"])
                check("installed_but_unpublished_denies_both_leaves",not request(server,old) and not request(server,new))
            with serving(f,tp) as server:
                check("listener_restart_still_locked",not request(server,new))
                work(f,"activate",tp)
                check("explicit_forward_recovery_exact_once",f.checkpoint()==cp3 and work(f,"state",tp)["generation"]==2)
                check("replacement_live_tls_allowed",request(server,new))
                check("retired_leaf_tls_denied",not request(server,old))
                current=statepath.read_bytes()
                # Deliberate rollback of only the credential marker, not the
                # independently signed witness. Restore exact fixture bytes.
                statepath.write_bytes(original)
                check("stale_gate_generation_denied",not request(server,new) and not request(server,old))
                statepath.write_bytes(current)
                check("exact_gate_restored",request(server,new))
            with serving(f,o.ZERO) as server:
                check("wrong_external_trust_pin_denied",not request(server,new))
            with serving(f,tp) as server:
                sink=f.processes["sink-a"]
                sink.send_signal(signal.SIGSTOP)
                try:
                    check("active_audit_timeout_denies_live_tls",not request(server,new) and sink.poll() is None)
                finally:
                    sink.send_signal(signal.SIGCONT)
                check("timeout_recovered_exact_generation",request(server,new) and f.checkpoint()==cp3)
            pin=cp3["sha256"]
            archive, archive_pin=f.pack("final",pin,tp)
            received=f.transfer_copy(archive,"final.zip")
            result=f.receive(received,"restored",pin,tp,archive_pin)
            check("public_rotation_archive_verified",result["events"]==3 and result["signed_records"]==6)
            replay=f.transfer_copy(old_archive,"old.zip")
            f.receive(replay,"replay",pin,tp,old_pin,expected=1)
            check("stale_signed_archive_replay_denied")
            raw=o.regular(archive,transfer.LIMIT)
            require(b.sha(raw)==archive_pin,"retained archive mismatch")
            with archive_output.open("xb") as out:
                out.write(raw)
                out.flush()
                os.fsync(out.fileno())
        finally:
            f.close()
    expected=list((UID_CASES if distinct else ())+BASE_CASES)
    require(cases==expected,"case inventory mismatch")
    return report_body(commit,distinct,archive_pin,pin,tp,initial["initial_binding_sha256"],prepared["replacement_binding_sha256"])


def report_body(commit,distinct,archive_pin,checkpoint_pin,trust_pin,initial_binding,replacement_binding):
    cases=list((UID_CASES if distinct else ())+BASE_CASES)
    return b.seal({"classification":"PHASE21C5_DISTINCT_UID_AUDITED_TLS_ROTATION_FIXTURE_ONLY" if distinct else "PHASE21C5_SAME_UID_AUDITED_TLS_ROTATION_FIXTURE_ONLY",
                   "candidate_commit":commit,"cases":cases,"case_count":len(cases),"distinct_uid":distinct,
                   "source_sha256":source_hashes(),"public_transfer_archive_pin":archive_pin,"checkpoint_pin":checkpoint_pin,
                   "trust_pin":trust_pin,"initial_binding_sha256":initial_binding,"replacement_binding_sha256":replacement_binding,
                   "actual_tls13_mtls":True,"actual_signed_crl":True,"actual_abrupt_producer_exits":4,
                   "signed_rotation_events":3,"signed_records":6,"actual_openbao_native_token_revocation":False,
                   "synthetic_backend_token_only":True,"actual_cross_host_transfer":False,
                   "independent_admin_or_hardware_custody":False,"actual_c1_c2_vm_acceptance":False,
                   "production_audit_integration":False,"independent_execution_attestation":False,**b.AUTHORITY})


def verify(report,commit,report_pin,distinct,archive):
    b.candidate(commit)
    require(g.pin(report_pin) and b.sha(b.encoded(report))==report_pin,"report pin mismatch")
    keys=("public_transfer_archive_pin","checkpoint_pin","trust_pin","initial_binding_sha256","replacement_binding_sha256")
    require(all(g.pin(report[k]) and report[k]!=o.ZERO for k in keys),"report pin shape")
    require(b.canonical(report)==b.canonical(report_body(commit,distinct,*(report[k] for k in keys))),"report mismatch")
    with tempfile.TemporaryDirectory(prefix="qe21c5-verify-") as td:
        target=Path(td)/"received"
        result=transfer.receive(archive,target,report[keys[0]],report[keys[2]],report[keys[1]],events.validate)
        trust=o.json_strict((target/"trust.json").read_bytes())
        chain=o.events(o.load_log(target/"sink-a","sink-a",trust["sink-a"],events.validate))
        tail=events.history(chain)
        require(result["events"]==3 and result["signed_records"]==6 and chain[0]["binding_sha256"]==report[keys[3]] and
                tail["binding_sha256"]==report[keys[4]] and tail["generation"]==2 and tail["phase"]=="ACTIVATE",
                "signed rotation history not bound to reported generation")
    return b.seal({"classification":"PHASE21C5_PINNED_FIXTURE_AND_SIGNED_ROTATION_ARCHIVE_VERIFIED_ONLY",
                   "candidate_commit":commit,"distinct_uid":distinct,"cases":report["case_count"],
                   "report_pin":report_pin,**b.AUTHORITY})


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("root",type=Path)
    p.add_argument("action",choices=("qualify","verify","setup","genesis","not-due","begin","recover-intent","unaudited-issue","prepare","activate","state","listener"))
    p.add_argument("--distinct",action="store_true")
    p.add_argument("--commit")
    p.add_argument("--output",type=Path)
    p.add_argument("--archive",type=Path)
    p.add_argument("--report",type=Path)
    p.add_argument("--report-pin")
    p.add_argument("--trust-pin")
    p.add_argument("--crash",default="none",choices=("none","after-lock","after-first","after-witness","after-commit","after-install"))
    args=p.parse_args()
    try:
        root=args.root
        if args.action=="qualify":
            require(args.output and args.archive and not args.output.exists() and not args.archive.exists(),"fresh outputs")
            if not args.distinct:
                b.new_loopback_namespace()
            result=qualify(args.commit,args.distinct,args.archive)
        elif args.action=="verify":
            result=verify(o.json_strict(o.regular(args.report)),args.commit,args.report_pin,args.distinct,args.archive)
        elif args.action=="setup":
            result=setup(root)
        elif args.action=="listener":
            listener(root,args.distinct,args.trust_pin)
            return
        else:
            c=gate(root,args.distinct,args.trust_pin)
            if args.action=="genesis":
                result=c.genesis()
            elif args.action in ("not-due","begin"):
                result={"rotation":c.begin_due(0 if args.action=="not-due" else 86400,args.crash)}
            elif args.action=="recover-intent":
                result=c.recover_intent(args.crash)
            elif args.action=="unaudited-issue":
                c.issue({k:b.sha(("unapproved-"+k).encode()) for k in g.KEYS[:3]})
                result={"unexpected":True}
            elif args.action=="prepare":
                result=prepare(root,args.distinct,args.trust_pin)
            elif args.action=="activate":
                crl=o.json_strict(o.regular(workspace(root)/"replacement.json",4096))
                def install_checked(value):
                    require(value["crl_digest"]==crl["sha256"], "replacement CRL binding mismatch")
                    issuer=ca.Controller(workspace(root)/"ca")
                    leaf=issuer.root/"gateway-2.pem"
                    require(ca.pin(leaf)==value["front_pin"] and issuer.verify_cert(leaf,issuer.root/crl["name"],g.clock()),
                            "replacement leaf or revocation mismatch")
                    install(root,crl)
                c.activate(install_checked,args.crash)
                result=c.snapshot()
            else:
                result=c.snapshot()
        if args.action in ("qualify","verify"):
            b.write_new(args.output,b.encoded(result))
        print(b.canonical(result).decode())
    except audit.ERRORS as exc:
        print("C5 fixture denied: "+str(exc),file=__import__("sys").stderr)
        raise SystemExit(1)


if __name__=="__main__":
    main()
