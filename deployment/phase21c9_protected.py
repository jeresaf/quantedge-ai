"""Protected synthetic credential generations and separate-UID key custody.

The trusted root fixture issues short-lived synthetic credentials. OpenSSL
CMS AuthEnvelopedData uses AES-256-GCM and RSA-OAEP/SHA-256; an independent
Ed25519 authorization signs the exact current envelope and audit checkpoint.
No real credentials, provider, external network, hardware or production use.
"""
import argparse
import base64
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import fcntl
import grp
import http.client
import json
import os
from pathlib import Path
import pwd
import select
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import time

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c3_gate as g
from deployment import phase21c4_qualification as q4
from deployment import phase21c5_events as e
from deployment import phase21c6_openbao as c6
from deployment import phase21c6_hosted as h6
from deployment import phase21c7_recovery as c7
from deployment import phase21c8_durable as c8
from deployment.phase21b_renewal import atomic

require=b.require
MODULE="deployment.phase21c9_protected"
KEY_UID=11220
LIMIT=1024*1024
FRAME=2*LIMIT
FIELDS=("classification","generation","binding_sha256","checkpoint_pin","envelope_sha256","recipient_pin","previous")
COMMON=("server.pem","server.key","custodian.pem","custodian.key","custodian.token","custodian-front.pem",
        "auditor.pem","auditor.key","auditor.token","auditor-front.pem")
GEN=("binding.json","front.pem","backend.pem","backend.key","front.crl","gateway.token")
CASES=(
    "distinct_unused_key_custodian", "actual_cms_authenticated_encrypted_generations",
    "initial_signed_authorization_committed", "signature_tamper_denied",
    "wrong_previous_authority_denied", "current_signed_authorization_committed",
    "old_signed_authorization_replay_denied", "identical_authorization_idempotent",
    "retired_envelope_digest_denied", "wrong_checkpoint_denied",
    "broker_plaintext_storage_removed", "broker_key_and_authority_state_denied",
    "native_key_custody_and_ciphertext_denied", "custodian_credential_storage_denied",
    "different_uid_rpc_denied", "current_envelope_opened_by_custodian",
    "authenticated_ciphertext_tamper_denied", "wrong_recipient_decryption_denied",
    "encrypted_broker_native_read", "encrypted_broker_auditor_read",
    "encrypted_broker_retired_tls_denied", "encrypted_broker_wrong_role_denied",
    "protected_broker_sigkill", "encrypted_broker_restart_exact_binding",
    "key_service_sigkill", "key_service_outage_read_denied",
    "key_service_outage_write_denied", "key_service_restart_authority_persisted",
    "key_service_restart_read_admitted", "key_missing_running_broker_denied",
    "key_missing_broker_restart_denied", "wrong_key_entitlement_denied",
    "original_key_recovered", "recovered_key_broker_read_admitted",
    "encrypted_backup_current_pin_verified", "stale_backup_restore_denied",
    "tampered_backup_restore_denied", "missing_envelope_running_broker_denied",
    "interrupted_restore_child_exit", "interrupted_restore_target_absent",
    "exact_current_envelope_restored", "restored_envelope_broker_restarted",
    "restored_native_read_exact", "restored_native_stale_cas_denied",
    "restored_native_auditor_exact", "final_checkpoint_no_rollback",
    "protected_storage_plaintext_absent", "protected_native_version_unchanged",
)
SOURCE_PATHS=(*c8.SOURCE_PATHS,"deployment/phase21c9_protected.py")


def run_ssl(*args,raw=None,check=True):
    p=subprocess.run(["openssl",*map(str,args)],input=raw,env=o.ENV,capture_output=True,timeout=20)
    if check:require(p.returncode==0,"fixture cryptographic operation denied")
    return p


def encode(data):return base64.b64encode(data).decode("ascii")


def decode(value,limit=LIMIT):
    require(type(value) is str and 0<len(value)<=2*limit,"encoded bytes limit")
    raw=base64.b64decode(value,validate=True)
    require(0<len(raw)<=limit and encode(raw)==value,"noncanonical encoded bytes")
    return raw


def recipient_pin(cert):
    return b.sha(run_ssl("x509","-in",cert,"-outform","DER").stdout)


def envelope(payload,cert):
    require(0<len(payload)<=LIMIT,"payload limit")
    raw=run_ssl("cms","-encrypt","-binary","-aes-256-gcm","-outform","DER","-recip",cert,
                "-keyopt","rsa_padding_mode:oaep","-keyopt","rsa_oaep_md:sha256",raw=payload).stdout
    require(0<len(raw)<=LIMIT,"envelope limit")
    return raw


def envelope_profile(raw):
    require(0<len(raw)<=LIMIT,"envelope limit")
    text=run_ssl("cms","-cmsout","-print","-inform","DER",raw=raw).stdout
    require(b"id-smime-ct-authEnvelopedData" in text and b"algorithm: aes-256-gcm" in text
            and b"algorithm: rsaesOaep" in text and text.count(b"OBJECT            :sha256")>=2,"unsupported CMS profile")


def open_envelope(raw,cert,key):
    envelope_profile(raw)
    out=run_ssl("cms","-decrypt","-binary","-inform","DER","-recip",cert,"-inkey",key,raw=raw).stdout
    require(0<len(out)<=LIMIT,"decrypted payload limit")
    return out


def ticket_body(generation,binding,checkpoint,envelope_pin,recipient,previous):
    require(type(generation) is int and generation in (1,2) and
            all(g.pin(x) and x!=o.ZERO for x in (binding,checkpoint,envelope_pin,recipient)) and
            g.pin(previous) and ((generation==1)==(previous==o.ZERO)),"invalid ticket authority")
    return {"classification":"QE21C9_FIXTURE_RECOVERY_AUTHORIZATION_V1","generation":generation,
            "binding_sha256":binding,"checkpoint_pin":checkpoint,"envelope_sha256":envelope_pin,
            "recipient_pin":recipient,"previous":previous}


def verify_ticket(public,row,recipient):
    body=o.verify_signed(public,row,FIELDS)
    expected=ticket_body(body["generation"],body["binding_sha256"],body["checkpoint_pin"],
                         body["envelope_sha256"],body["recipient_pin"],body["previous"])
    require(b.canonical(body)==b.canonical(expected) and body["recipient_pin"]==recipient,"ticket mismatch")
    return row


def advance(current,new):
    if current is None:
        require(new["generation"]==1 and new["previous"]==o.ZERO,"first authorization not genesis")
        return new
    if b.canonical(current)==b.canonical(new):return current
    require(current["generation"]==1 and new["generation"]==2 and new["previous"]==current["sha256"]
            and new["checkpoint_pin"]!=current["checkpoint_pin"] and
            new["binding_sha256"]!=current["binding_sha256"] and
            new["envelope_sha256"]!=current["envelope_sha256"],"nonmonotonic authorization")
    return new


def request_for(ticket,op="check",raw=None):
    obj={"op":op,"generation":ticket["generation"],"ticket_pin":ticket["sha256"],
         "checkpoint_pin":ticket["checkpoint_pin"],"binding_sha256":ticket["binding_sha256"],
         "envelope_sha256":ticket["envelope_sha256"]}
    if raw is not None:obj["envelope"]=encode(raw)
    return obj


def exact_request(req,ticket):
    require(type(req) is dict and req.get("op") in ("check","load"),"invalid key custody operation")
    op=req["op"];raw=decode(req["envelope"]) if op=="load" else None
    require(b.canonical(req)==b.canonical(request_for(ticket,op,raw)),"authorization request not current")
    if raw is not None:require(b.sha(raw)==ticket["envelope_sha256"],"envelope hash mismatch")
    return raw


def store_payload(root,generation):
    common=root/"broker-credentials";gen=c7.bundle(root,generation)
    files={name:encode(o.regular(common/name,128*1024)) for name in COMMON}
    files.update({name:encode(o.regular(gen/name,128*1024)) for name in GEN})
    if generation==2:files["retired-probe.token"]=encode(o.regular(c7.bundle(root,1)/"gateway.token",1024))
    return b.encoded({"generation":generation,"files":files})


def payload_files(raw,generation):
    obj=g.strict(raw);require(type(obj) is dict and set(obj)=={"generation","files"} and
                             type(obj["generation"]) is int and obj["generation"]==generation,"payload generation")
    names=set(COMMON+GEN)|({"retired-probe.token"} if generation==2 else set())
    require(type(obj["files"]) is dict and set(obj["files"])==names,"payload file inventory")
    return {k:decode(v,128*1024) for k,v in obj["files"].items()}


def private_key_ready(root):
    key=root/"key-custody"/"recipient.key"
    cert=root/"public"/"c9-recipient.pem"
    st=key.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==KEY_UID and stat.S_IMODE(st.st_mode)==0o600,"key unavailable")
    require(run_ssl("pkey","-in",key,"-pubout").stdout==run_ssl("x509","-in",cert,"-pubkey","-noout").stdout,
            "recipient key mismatch")
    return cert,key


def state(root):
    return root/"key-custody"/"authorization.json"


def authority(root):
    return root/"public"/"c9-authority.pem"


def current_ticket(root):
    return verify_ticket(authority(root),g.strict(o.regular(state(root),16384)),
                         recipient_pin(root/"public"/"c9-recipient.pem"))


def custody_update(root,new):
    cert,_=private_key_ready(root)
    verified=verify_ticket(authority(root),new,recipient_pin(cert))
    with o.locked(root/"key-custody"/"lock"):
        old=current_ticket(root) if state(root).exists() else None
        value=advance(old,verified)
        if old!=value:atomic(state(root),b.encoded(value))
        return value


def read_exact(sock,n):
    out=bytearray()
    while len(out)<n:
        chunk=sock.recv(n-len(out))
        require(bool(chunk),"short private RPC")
        out.extend(chunk)
    return bytes(out)


def send(sock,obj):
    raw=b.encoded(obj);require(0<len(raw)<=FRAME,"private RPC size")
    sock.sendall(struct.pack("!I",len(raw))+raw)


def receive(sock):
    n=struct.unpack("!I",read_exact(sock,4))[0]
    require(0<n<=FRAME,"private RPC bound")
    return g.strict(read_exact(sock,n))


def peer(sock):
    return struct.unpack("3i",sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1:]


def custody_path(root):return root/"c9-rpc"/"key.sock"


def custody_serve(root):
    from deployment.phase21_process_isolation import identity
    q4.isolated();identity(os.getpid(),KEY_UID)
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
        server.bind(str(custody_path(root)));custody_path(root).chmod(0o666);server.listen(8)
        while True:
            client,_=server.accept()
            with client:
                client.settimeout(5)
                try:
                    require(peer(client)==(c7.BROKER_UID,c7.BROKER_UID),"unauthorized key peer")
                    req=receive(client)
                    with o.locked(root/"key-custody"/"lock",shared=True):
                        ticket=current_ticket(root)
                        raw=exact_request(req,ticket)
                        cert,key=private_key_ready(root)
                        if raw is None:out={"ok":True}
                        else:
                            plaintext=open_envelope(raw,cert,key)
                            files=payload_files(plaintext,ticket["generation"])
                            require(e.digest(g.binding(g.strict(files["binding.json"])))==ticket["binding_sha256"],"decrypted binding mismatch")
                            out={"ok":True,"payload":encode(plaintext)}
                    send(client,out)
                except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
                    try:send(client,{"ok":False})
                    except OSError:pass


def rpc(root,req):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
        sock.settimeout(6);sock.connect(str(custody_path(root)))
        require(peer(sock)==(KEY_UID,KEY_UID),"wrong key custodian peer")
        send(sock,req)
        return receive(sock)


def protected_dir(root):return root/"protected-credentials"


def protected_file(root):return protected_dir(root)/"current.cms"


def protected_ticket(root):
    return g.strict(o.regular(c7.check_file(protected_dir(root)/"current-ticket.json",c7.BROKER_UID),16384))


def restore_envelope(source,target,public,signed,recipient,expected_pin,crash=False):
    row=verify_ticket(public,signed,recipient)
    require(row["generation"]==2 and row["sha256"]==expected_pin,"restore not current authorized generation")
    raw=o.regular(source,LIMIT)
    require(b.sha(raw)==row["envelope_sha256"],"restore ciphertext mismatch")
    envelope_profile(raw)
    require(not target.exists() and not target.is_symlink(),"restore target exists")
    staged=target.with_name(".restore-staged")
    require(not staged.exists(),"staged restore exists")
    fd=os.open(staged,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as out:out.write(raw);out.flush();os.fsync(out.fileno())
    if crash:os._exit(97)
    require(not target.exists(),"restore target appeared")
    os.chown(staged,0,c7.BROKER_UID);staged.chmod(0o440)
    os.rename(staged,target)
    fd=os.open(target.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
    require(b.sha(o.regular(target,LIMIT))==row["envelope_sha256"],"published restore mismatch")


@contextmanager
def memory_file(raw):
    fd=os.memfd_create("qe21c9-ephemeral",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
    try:
        with os.fdopen(os.dup(fd),"wb") as file:file.write(raw);file.flush()
        fcntl.fcntl(fd,getattr(fcntl,"F_ADD_SEALS",1033),15)
        require(fcntl.fcntl(fd,getattr(fcntl,"F_GET_SEALS",1034))&15==15,"memory file not sealed")
        yield "/proc/self/fd/"+str(fd)
    finally:os.close(fd)


def cert_pin(raw):
    return b.sha(ssl.PEM_cert_to_DER_cert(raw.decode("ascii")))


def expiration(kind,raw):
    args=("x509","-noout","-enddate") if kind=="cert" else ("crl","-noout","-nextupdate")
    value=run_ssl(*args,raw=raw).stdout.decode("ascii").strip().split("=",1)[1]
    return int(datetime.strptime(value,"%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).timestamp())


def token(raw):
    text=raw.decode("ascii")
    require(1<len(text)<=1024 and all(33<=ord(ch)<=126 for ch in text),"invalid synthetic token")
    return text


def material(root,files):
    from deployment.phase21_transport_identity import client_context
    binding=g.binding(g.strict(files["binding.json"]))
    gateway=token(files["gateway.token"])
    actual=g.binding({"front_pin":cert_pin(files["front.pem"]),"backend_pin":cert_pin(files["backend.pem"]),
                      "token_digest":c6.token_digest(gateway),"crl_digest":b.sha(files["front.crl"]),
                      "cert_expires":min(expiration("cert",files["front.pem"]),expiration("cert",files["backend.pem"])),
                      "crl_expires":expiration("crl",files["front.crl"]),"token_expires":binding["token_expires"]})
    require(actual==binding,"protected material binding mismatch")
    ca=root/"public"/"front-ca.pem"
    run_ssl("crl","-CAfile",ca,"-verify","-noout",raw=files["front.crl"])
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version=tls.maximum_version=ssl.TLSVersion.TLSv1_3
    def chain(ctx,cert,key):
        with memory_file(cert) as cp,memory_file(key) as kp:ctx.load_cert_chain(cp,kp)
    chain(tls,files["server.pem"],files["server.key"])
    with memory_file(ca.read_bytes()+files["front.crl"]) as path:tls.load_verify_locations(cafile=path)
    tls.verify_mode=ssl.CERT_REQUIRED;tls.verify_flags|=ssl.VERIFY_CRL_CHECK_LEAF
    require(tls.cert_store_stats()["crl"]==1,"protected CRL not installed")
    pins={binding["front_pin"]:"gateway"};upstream={}
    for role,cert,key,tok in (("gateway","backend.pem","backend.key","gateway.token"),
              ("custodian","custodian.pem","custodian.key","custodian.token"),("auditor","auditor.pem","auditor.key","auditor.token")):
        ctx=client_context(root/"public"/"backend.pem");chain(ctx,files[cert],files[key])
        upstream[role]=(ctx,token(files[tok]))
        if role!="gateway":pins[cert_pin(files[role+"-front.pem"])]=role
    return binding,tls,pins,upstream,token(files["retired-probe.token"])


def protected_broker(root,trust_pin):
    from deployment.phase21_process_isolation import identity
    from deployment.phase21_transport_identity import FrontServer,Handler,FRONT_PORT
    from deployment.phase21_openbao_fixture import call
    q4.isolated();identity(os.getpid(),c7.BROKER_UID)
    gate=c7.gate_for(root,trust_pin)
    ticket=protected_ticket(root)
    verify_ticket(authority(root),ticket,recipient_pin(root/"public"/"c9-recipient.pem"))
    require(ticket["generation"]==2,"not replacement generation")
    raw=o.regular(c7.check_file(protected_file(root),c7.BROKER_UID),LIMIT)
    require(b.sha(raw)==ticket["envelope_sha256"],"encrypted file pin mismatch")
    with gate.admission() as active:
        require(active is not None and e.digest(active)==ticket["binding_sha256"] and
                gate.checkpoint()[0]["sha256"]==ticket["checkpoint_pin"],"protected startup gate mismatch")
        answer=rpc(root,request_for(ticket,"load",raw))
        require(answer.get("ok") is True,"custodian refused load")
        files=payload_files(decode(answer["payload"]),2)
        binding,tls,pins,upstream,retired=material(root,files)
        require(binding==active,"decrypted material not active")
    del files,answer,raw
    with FrontServer(("127.0.0.1",FRONT_PORT),Handler) as server:
        server.audit_path=root/"producer"/"front.jsonl";server.decisions=[]
        server.tls=tls;server.pins=pins;server.upstream=upstream
        server.rotation_gate=gate;server.rotation_binding=binding
        expected_pins=dict(pins);expected_upstream=dict(upstream)
        def guard(active):
            try:
                if active!=binding or server.tls is not tls or server.upstream!=expected_upstream or server.pins!=expected_pins:return False
                if gate.checkpoint()[0]["sha256"]!=ticket["checkpoint_pin"]:return False
                if b.sha(o.regular(c7.check_file(protected_file(root),c7.BROKER_UID),LIMIT))!=ticket["envelope_sha256"]:return False
                if rpc(root,request_for(ticket))!={"ok":True}:return False
                ctx,bearer=upstream["gateway"]
                if c6.token_digest(bearer)!=active["token_digest"]:return False
                status,obj=call(ctx,"GET",c6.DATA,bearer)
                return status==200 and obj["data"]["metadata"]["version"]==2 and call(ctx,"GET",c6.META,bearer)[0]==403 and call(ctx,"GET",c6.DATA,retired)[0]==403
            except (OSError,ValueError,KeyError,TypeError,http.client.HTTPException,subprocess.SubprocessError):return False
        server.rotation_material_matches=guard
        print("READY",flush=True);server.serve_forever()


def source_hashes():
    base=Path(__file__).resolve().parents[1]
    return {p:b.sha((base/p).read_bytes()) for p in SOURCE_PATHS}


def receipt(commit,baseline7,baseline8,rows,initial,replacement,trust,checkpoint,archive_pin,
            old_snapshot,new_snapshot,old_ticket,current_ticket_pin,old_envelope,current_envelope,recipient,signer):
    return b.seal({"classification":"PHASE21C9_DISTINCT_UID_PROTECTED_CREDENTIAL_RECOVERY_FIXTURE_ONLY",
      "candidate_commit":commit,"source_sha256":source_hashes(),"cases":rows,"case_count":len(rows),
      "baseline_c7_cases":baseline7,"baseline_c8_cases":baseline8,
      "baseline_c7_case_count":len(baseline7),"baseline_c8_case_count":len(baseline8),
      "initial_binding_sha256":initial,"replacement_binding_sha256":replacement,"trust_pin":trust,
      "checkpoint_pin":checkpoint,"public_archive_sha256":archive_pin,"binary_sha256":h6.BINARY_PIN,
      "pre_rotation_snapshot_manifest_sha256":old_snapshot,"current_snapshot_manifest_sha256":new_snapshot,
      "old_ticket_pin":old_ticket,"current_ticket_pin":current_ticket_pin,
      "old_envelope_sha256":old_envelope,"current_envelope_sha256":current_envelope,
      "recipient_certificate_pin":recipient,"authority_public_key_pin":signer,
      "broker_uid":c7.BROKER_UID,"native_uid":c7.BAO_UID,"key_custodian_uid":KEY_UID,
      "actual_cms_aes256_gcm_rsa_oaep":True,"actual_ed25519_recovery_authorizations":True,
      "protected_broker_generation_storage":True,"runtime_tls_keys_in_sealed_memfds":True,
      "actual_key_service_restart":True,"actual_key_missing_and_wrong_key_denied":True,
      "actual_interrupted_restore_child_exit":True,"actual_encrypted_backup_restore":True,
      "actual_native_raft_store":True,"actual_native_restarts":4,"actual_cold_native_restore":True,
      "actual_current_native_revocation_persisted":True,"actual_cross_host_transfer":False,
      "actual_protected_envelope_exported":False,"actual_private_key_exported":False,
      "independent_admin_or_hardware_custody":False,"irreversible_key_loss_recovery":False,
      "production_protected_storage":False,"production_disaster_recovery":False,
      "actual_c1_c2_vm_acceptance":False,"independent_execution_attestation":False,
      "signed_rotation_events":3,"signed_rotation_records":6,"distinct_recipient_verified":True,**b.AUTHORITY})


PIN_FIELDS=("initial_binding_sha256","replacement_binding_sha256","trust_pin","checkpoint_pin","public_archive_sha256",
            "pre_rotation_snapshot_manifest_sha256","current_snapshot_manifest_sha256","old_ticket_pin","current_ticket_pin",
            "old_envelope_sha256","current_envelope_sha256","recipient_certificate_pin","authority_public_key_pin")


def verify(report,commit,pin,archive):
    b.candidate(commit)
    require(type(report) is dict and b.sha(b.encoded(report))==pin,"external report pin mismatch")
    require(report["cases"]==list(CASES) and report["baseline_c7_cases"]==list(c7.CASES)
            and report["baseline_c8_cases"]==list(c8.CASES),"case inventory")
    pins=[report[k] for k in PIN_FIELDS]
    require(all(g.pin(x) and x!=o.ZERO for x in pins) and len(set(pins))==len(pins),"invalid report pins")
    require(b.encoded(report)==b.encoded(receipt(commit,list(c7.CASES),list(c8.CASES),list(CASES),*pins)),
            "source, scope or report mismatch")
    h6.validate_public(archive,pins[4],report)
    return b.seal({"classification":"PHASE21C9_PINNED_PROTECTED_CREDENTIAL_RECOVERY_FIXTURE_VERIFIED_ONLY",
        "candidate_commit":commit,"report_pin":pin,"public_archive_sha256":pins[4],
        "native_cases":len(CASES),"baseline_c7_cases":len(c7.CASES),"baseline_c8_cases":len(c8.CASES),
        "key_custodian_uid":KEY_UID,"actual_encrypted_backup_restore":True,
        "actual_cross_host_transfer":False,"independent_execution_attestation":False,**b.AUTHORITY})


class Recovery(c8.Recovery):
    def __init__(self):
        super().__init__()
        self.protected_rows=[];self.key_process=None;self.protected_process=None

    def check_protected(self,name,condition=True):
        require(condition and len(self.protected_rows)<len(CASES) and CASES[len(self.protected_rows)]==name,
                "C9 case failed: "+name)
        self.protected_rows.append(name)

    def key_command(self,*args):
        cmd=["/usr/bin/setpriv",f"--reuid={KEY_UID}",f"--regid={KEY_UID}","--clear-groups",
             "--inh-caps=-all","--ambient-caps=-all","--bounding-set=-all","--no-new-privs","--",
             sys.executable,"-B","-m",MODULE,*map(str,args)]
        env=dict(q4.ENV,PYTHONPATH=str(self.f.source),HOME=str(self.root/"key-custody"))
        return cmd,env

    def key_exec(self,*args,raw=None,expected=0):
        cmd,env=self.key_command(*args)
        result=subprocess.run(cmd,env=env,cwd=self.f.source,umask=0o077,input=raw,capture_output=True,timeout=30)
        require(result.returncode==expected,"key custodian operation did not meet expectation: "+str(args[0])+" "+result.stderr.decode("ascii",errors="replace")[-300:])
        return result

    def role_exec(self,role,*args,raw=None,expected=0):
        cmd,env=self.f.command(role,MODULE,args)
        result=subprocess.run(cmd,env=env,cwd=self.f.source,umask=0o077,input=raw,capture_output=True,timeout=25)
        require(result.returncode==expected,"protected role operation did not meet expectation: "+str(args[0])+" "+result.stderr.decode("ascii",errors="replace")[-300:])
        return result

    def start_key(self):
        from deployment.phase21_process_isolation import identity
        require(self.key_process is None,"key service already running")
        if custody_path(self.root).exists():custody_path(self.root).unlink()
        cmd,env=self.key_command("custody-serve",self.root)
        self.key_process=subprocess.Popen(cmd,env=env,cwd=self.f.source,umask=0o077,stdin=subprocess.DEVNULL,
                                           stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        for _ in range(200):
            require(self.key_process.poll() is None,"key custody service startup exited")
            if custody_path(self.root).is_socket():
                identity(self.key_process.pid,KEY_UID);return
            time.sleep(.025)
        raise ValueError("key custody service not ready")

    def stop_key(self):
        require(self.key_process is not None and self.key_process.poll() is None,"key service not running")
        self.key_process.kill()
        require(self.key_process.wait(timeout=5)==-signal.SIGKILL,"key custody process kill not observed")
        self.key_process.communicate(timeout=5);self.key_process=None

    def start_protected(self,expected=None):
        from deployment.phase21_process_isolation import identity
        require(self.protected_process is None,"protected broker already running")
        cmd,env=self.f.command("producer",MODULE,("broker",self.root,self.trust_pin))
        log=(self.issuer/("protected-broker-"+str(len(self.logs))+".log")).open("wb");self.logs.append(log)
        p=subprocess.Popen(cmd,env=env,cwd=self.f.source,umask=0o077,stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE,stderr=log)
        if expected is not None:
            try:require(p.wait(timeout=25)==expected,"protected broker exit mismatch")
            finally:
                if p.poll() is None:p.kill();p.wait(timeout=5)
                p.stdout.close()
            return
        self.protected_process=p
        ready=bool(select.select([p.stdout],[],[],25)[0]) and p.stdout.readline(32)==b"READY\n" and p.poll() is None
        require(ready,"protected broker startup failed: "+Path(log.name).read_text(errors="replace")[-300:])
        identity(p.pid,c7.BROKER_UID)

    def stop_protected(self):
        require(self.protected_process is not None and self.protected_process.poll() is None,"protected broker not live")
        self.protected_process.kill()
        require(self.protected_process.wait(timeout=5)==-signal.SIGKILL,"protected broker SIGKILL missing")
        self.protected_process.stdout.close();self.protected_process=None

    def exercise(self,checkpoint,binding,proxy,admin,old_token,new_token,old_back,new_back,other_back,
                 old_front,new_front,custodian,auditor,v1,v2,serial,private):
        super().exercise(checkpoint,binding,proxy,admin,old_token,new_token,old_back,new_back,other_back,
                         old_front,new_front,custodian,auditor,v1,v2,serial,private)
        from deployment.phase21_process_isolation import identity,proc_status,read_worker
        from deployment.phase21_transport_identity import front_request
        from deployment.phase21c4_audit import trust
        import shutil
        root=self.root
        self.trust_pin=b.sha(trust(root)[0])
        require(KEY_UID not in (c7.BROKER_UID,c7.BAO_UID) and KEY_UID not in self.f.uids.values(),"key UID collision")
        for lookup in (pwd.getpwuid,grp.getgrgid):
            try:lookup(KEY_UID)
            except KeyError:pass
            else:raise ValueError("key UID already assigned")
        for proc in Path("/proc").iterdir():
            if proc.name.isdigit():
                try:status=proc_status(int(proc.name))
                except FileNotFoundError:continue
                require(KEY_UID not in map(int,status["Uid"].split()+status["Gid"].split()),"key principal already active")
        custody=root/"key-custody";custody.mkdir(mode=0o700);os.chown(custody,KEY_UID,KEY_UID)
        rpcdir=root/"c9-rpc";rpcdir.mkdir(mode=0o755);os.chown(rpcdir,KEY_UID,KEY_UID);rpcdir.chmod(0o755)
        self.key_exec("custody-init",root)
        cert=root/"public"/"c9-recipient.pem"
        cert.write_bytes(o.regular(custody/"recipient.pem",32768));cert.chmod(0o444)
        signer=self.issuer/"c9-approval";signer.mkdir(mode=0o700);o.keypair(signer)
        authority(root).write_bytes(o.regular(signer/"public.pem",8192));authority(root).chmod(0o444)
        self.recipient=recipient_pin(cert);self.signer=b.sha(authority(root).read_bytes())
        self.check_protected("distinct_unused_key_custodian")
        old_payload=store_payload(root,1);new_payload=store_payload(root,2)
        old_raw=envelope(old_payload,cert);new_raw=envelope(new_payload,cert)
        envelope_profile(old_raw);envelope_profile(new_raw)
        require(old_raw!=new_raw and all(x.encode() not in new_raw+old_raw for x in private),"ciphertext fixture exposure")
        self.check_protected("actual_cms_authenticated_encrypted_generations")
        old=o.signed(signer,ticket_body(1,self.old_binding,self.old_checkpoint,b.sha(old_raw),self.recipient,o.ZERO))
        current=o.signed(signer,ticket_body(2,binding,checkpoint,b.sha(new_raw),self.recipient,old["sha256"]))
        self.old_ticket=old;self.current=current
        self.key_exec("authorize",root,raw=b.encoded(old))
        self.check_protected("initial_signed_authorization_committed",g.strict(state(root).read_bytes())==old)
        fake=dict(current,signature="0"*128)
        self.key_exec("authorize",root,raw=b.encoded(fake),expected=1);self.check_protected("signature_tamper_denied")
        wrong=o.signed(signer,ticket_body(2,binding,checkpoint,b.sha(new_raw),self.recipient,b.sha(b"wrong predecessor")))
        self.key_exec("authorize",root,raw=b.encoded(wrong),expected=1);self.check_protected("wrong_previous_authority_denied")
        self.key_exec("authorize",root,raw=b.encoded(current))
        self.check_protected("current_signed_authorization_committed",g.strict(state(root).read_bytes())==current)
        self.key_exec("authorize",root,raw=b.encoded(old),expected=1);self.check_protected("old_signed_authorization_replay_denied")
        self.key_exec("authorize",root,raw=b.encoded(current))
        self.check_protected("identical_authorization_idempotent",g.strict(state(root).read_bytes())==current)
        self.start_key()
        def role_probe(req,role="producer",want=True):
            self.role_exec(role,"probe-rpc",root,"allow" if want else "deny",raw=b.encoded(req))
        role_probe(request_for(old,"load",old_raw),want=False);self.check_protected("retired_envelope_digest_denied")
        bad=request_for(current);bad["checkpoint_pin"]=self.old_checkpoint
        role_probe(bad,want=False);self.check_protected("wrong_checkpoint_denied")
        pdir=protected_dir(root);pdir.mkdir(mode=0o750);os.chown(pdir,0,c7.BROKER_UID);pdir.chmod(0o750)
        def owned(path,raw):
            b.write_new(path,raw);os.chown(path,0,c7.BROKER_UID);path.chmod(0o440)
        owned(protected_file(root),new_raw);owned(pdir/"current-ticket.json",b.encoded(current))
        backup=self.issuer/"protected-current.cms";b.write_new(backup,new_raw);backup.chmod(0o600)
        old_backup=self.issuer/"protected-old.cms";b.write_new(old_backup,old_raw);old_backup.chmod(0o600)
        # Template C.7/C.8 used temporary plaintext broker credentials. Stop
        # that broker and remove its entire dedicated persistent directory.
        proxy.kill();require(proxy.wait(timeout=5)==-signal.SIGKILL,"old broker not stopped")
        shutil.rmtree(root/"broker-credentials")
        self.check_protected("broker_plaintext_storage_removed",not (root/"broker-credentials").exists())
        del old_payload,new_payload
        spec={"files":[str(custody/"recipient.key"),str(state(root)),str(signer/"key.pem")],
              "dirs":[str(custody),str(signer)],"pids":[self.key_process.pid]}
        self.check_protected("broker_key_and_authority_state_denied",
            self.f.run("producer","probe","--request",b.canonical(spec).decode())=={"denied":True})
        cfg={"role":"openbao","mode":"probe","key":str(root/"native-credentials"/"server.key"),
             "deny_files":[str(custody/"recipient.key"),str(state(root)),str(protected_file(root))],
             "deny_dirs":[str(custody),str(pdir)],"deny_pids":[self.key_process.pid]}
        read_worker(self.f.source,{"openbao":self.home},"openbao",cfg)
        self.check_protected("native_key_custody_and_ciphertext_denied")
        self.key_exec("deny-store",root)
        self.check_protected("custodian_credential_storage_denied")
        role_probe(request_for(current),"reader",False);self.check_protected("different_uid_rpc_denied")
        role_probe(request_for(current,"load",new_raw));self.check_protected("current_envelope_opened_by_custodian")
        tampered=new_raw[:-1]+bytes([new_raw[-1]^1])
        self.key_exec("decrypt-negative",root,"tamper",raw=tampered)
        self.check_protected("authenticated_ciphertext_tamper_denied")
        self.key_exec("decrypt-negative",root,"wrong-key",raw=new_raw)
        self.check_protected("wrong_recipient_decryption_denied")

        def front(name,ctx,status,path=c6.DATA,method="GET",payload=None,expected=None):
            actual,data=front_request(ctx,method,path,body=payload)
            self.check_protected(name,actual==status and (expected is None or data==expected))
        def deny(name,ctx,path=c6.DATA,method="GET",payload=None):
            front(name,ctx,503,path,method,payload,{"error":"rotation unavailable"})
        expected={"fixture":v2,"version":2}
        self.start_protected()
        front("encrypted_broker_native_read",new_front[0],200,expected=expected)
        front("encrypted_broker_auditor_read",auditor[0],200,c6.META,expected={"version":2})
        try:front_request(old_front[0],"GET",c6.DATA)
        except c6.TLS_FAILURES:self.check_protected("encrypted_broker_retired_tls_denied")
        else:raise ValueError("retired TLS admitted")
        front("encrypted_broker_wrong_role_denied",new_front[0],403,c6.META,expected={"error":"denied"})
        self.stop_protected();self.check_protected("protected_broker_sigkill")
        self.start_protected();front("encrypted_broker_restart_exact_binding",new_front[0],200,expected=expected)
        self.stop_key();self.check_protected("key_service_sigkill")
        deny("key_service_outage_read_denied",new_front[0])
        deny("key_service_outage_write_denied",custodian[0],method="POST",payload={"cas":2,"fixture":v1})
        self.start_key()
        self.check_protected("key_service_restart_authority_persisted",g.strict(state(root).read_bytes())==current)
        front("key_service_restart_read_admitted",new_front[0],200,expected=expected)
        key=custody/"recipient.key";held=custody/"held-recipient.key"
        key.rename(held);deny("key_missing_running_broker_denied",new_front[0])
        self.stop_protected();self.start_protected(expected=1);self.check_protected("key_missing_broker_restart_denied")
        (custody/"wrong.key").rename(key)
        role_probe(request_for(current,"load",new_raw),want=False)
        self.check_protected("wrong_key_entitlement_denied")
        key.rename(custody/"wrong.key");held.rename(key)
        role_probe(request_for(current,"load",new_raw));self.check_protected("original_key_recovered")
        self.start_protected();front("recovered_key_broker_read_admitted",new_front[0],200,expected=expected)
        self.check_protected("encrypted_backup_current_pin_verified",b.sha(backup.read_bytes())==current["envelope_sha256"])
        def rejected(src,signed,target):
            try:restore_envelope(src,target,authority(root),signed,self.recipient,current["sha256"])
            except (ValueError,OSError):require(not target.exists(),"rejected restore published")
            else:raise ValueError("invalid protected restore admitted")
        rejected(old_backup,old,self.issuer/"rejected-old.cms");self.check_protected("stale_backup_restore_denied")
        tamper_backup=self.issuer/"tampered.cms";tamper_backup.write_bytes(tampered)
        rejected(tamper_backup,current,self.issuer/"rejected-tamper.cms");self.check_protected("tampered_backup_restore_denied")
        protected_file(root).unlink()
        deny("missing_envelope_running_broker_denied",new_front[0])
        cmd=[sys.executable,"-B","-m",MODULE,"restore-crash",str(root),str(backup),current["sha256"]]
        proc=subprocess.run(cmd,cwd=self.f.source,env=dict(q4.ENV,PYTHONPATH=str(self.f.source)),capture_output=True,timeout=25)
        self.check_protected("interrupted_restore_child_exit",proc.returncode==97)
        staged=pdir/".restore-staged"
        self.check_protected("interrupted_restore_target_absent",staged.is_file() and not protected_file(root).exists())
        staged.unlink()
        restore_envelope(backup,protected_file(root),authority(root),current,self.recipient,current["sha256"])
        self.check_protected("exact_current_envelope_restored",b.sha(protected_file(root).read_bytes())==current["envelope_sha256"])
        self.stop_protected();self.start_protected();self.check_protected("restored_envelope_broker_restarted")
        front("restored_native_read_exact",new_front[0],200,expected=expected)
        front("restored_native_stale_cas_denied",custodian[0],400,method="POST",payload={"cas":1,"fixture":v1},expected={"error":"upstream denied"})
        front("restored_native_auditor_exact",auditor[0],200,c6.META,expected={"version":2})
        self.check_protected("final_checkpoint_no_rollback",self.f.checkpoint()["sha256"]==checkpoint and
                             g.strict(state(root).read_bytes())==current)
        require({x.name for x in pdir.iterdir()}=={"current.cms","current-ticket.json"},"protected store inventory")
        raw=protected_file(root).read_bytes()+ (pdir/"current-ticket.json").read_bytes()
        self.check_protected("protected_storage_plaintext_absent",all(x.encode() not in raw for x in private)
                             and b"-----BEGIN PRIVATE KEY-----" not in raw)
        obj=self.api("GET",c6.DATA,new_token,ctx=new_back[0],want=(200,))["data"]
        self.api("GET",c6.DATA,old_token,ctx=new_back[0],want=(403,))
        self.check_protected("protected_native_version_unchanged",obj["data"]=={"fixture":v2} and obj["metadata"]["version"]==2)

    def receipt(self,commit,baseline,initial,replacement,trust,checkpoint,archive_pin):
        require(self.rows==list(c8.CASES) and self.protected_rows==list(CASES),"C9 incomplete")
        return receipt(commit,baseline,self.rows,self.protected_rows,initial,replacement,trust,checkpoint,archive_pin,
            self.old_pin,self.new_pin,self.old_ticket["sha256"],self.current["sha256"],
            self.old_ticket["envelope_sha256"],self.current["envelope_sha256"],self.recipient,self.signer)

    def close(self):
        for p in (self.protected_process,self.key_process):
            if p is not None:
                if p.poll() is None:p.kill();p.wait(timeout=5)
                if p.stdout:p.stdout.close()
                if p.stderr:p.stderr.close()
        super().close()


def child_action(args):
    from deployment.phase21_process_isolation import identity,deny_file,deny_directory
    root=Path(args.params[0])
    if args.action in ("custody-init","authorize","custody-serve","deny-store","decrypt-negative"):
        q4.isolated();identity(os.getpid(),KEY_UID)
    if args.action=="custody-init":
        private=root/"key-custody"
        run_ssl("req","-x509","-newkey","rsa:3072","-nodes","-days","1","-subj","/CN=QE21C9-fixture",
                "-keyout",private/"recipient.key","-out",private/"recipient.pem")
        run_ssl("genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:3072","-out",private/"wrong.key")
        for name in ("recipient.key","wrong.key"):(private/name).chmod(0o600)
        (private/"lock").touch(mode=0o600)
    elif args.action=="authorize":custody_update(root,g.strict(sys.stdin.buffer.read(16385)))
    elif args.action=="custody-serve":custody_serve(root)
    elif args.action=="deny-store":
        deny_directory(protected_dir(root));deny_file(protected_file(root))
        deny_file(protected_file(root),writing=True)
    elif args.action=="decrypt-negative":
        raw=sys.stdin.buffer.read(LIMIT+1);cert,key=private_key_ready(root)
        if args.params[1]=="wrong-key":key=root/"key-custody"/"wrong.key"
        try:open_envelope(raw,cert,key)
        except ValueError:return
        raise ValueError("invalid ciphertext/key opened")
    elif args.action=="probe-rpc":
        try:result=rpc(root,g.strict(sys.stdin.buffer.read(FRAME+1)))
        except (OSError,ValueError):result={"ok":False}
        require((result.get("ok") is True)==(args.params[1]=="allow"),"custody RPC expectation")
        if result.get("ok") is True and "payload" in result:payload_files(decode(result["payload"]),2)
    elif args.action=="broker":protected_broker(root,args.params[1])
    elif args.action=="restore-crash":
        q4.isolated();require(os.geteuid()==0,"fixture root restore")
        restore_envelope(Path(args.params[1]),protected_file(root),authority(root),protected_ticket(root),
                         recipient_pin(root/"public"/"c9-recipient.pem"),args.params[2],True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("qualify","verify","custody-init","authorize","custody-serve","deny-store",
                                     "decrypt-negative","probe-rpc","broker","restore-crash"))
    p.add_argument("params",nargs="*")
    p.add_argument("--commit");p.add_argument("--binary",type=Path);p.add_argument("--output",type=Path)
    p.add_argument("--archive",type=Path);p.add_argument("--report",type=Path);p.add_argument("--report-pin")
    args=p.parse_args()
    if args.action=="qualify":
        require(args.binary is not None and not args.output.exists() and not args.archive.exists(),"fresh outputs required")
        r=c7.qualify(args.commit,args.binary,args.output,args.archive,Recovery())
        print(b.canonical({"classification":r["classification"],"case_count":r["case_count"],
                           "baseline_c7_cases":r["baseline_c7_case_count"],"baseline_c8_cases":r["baseline_c8_case_count"]}).decode())
    elif args.action=="verify":
        r=verify(o.json_strict(o.regular(args.report)),args.commit,args.report_pin,args.archive)
        b.write_new(args.output,b.encoded(r));print(b.canonical(r).decode())
    else:
        try:child_action(args)
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
            import traceback
            frame=traceback.extract_tb(exc.__traceback__)[-1]
            print(f"{args.action}: {type(exc).__name__} at {Path(frame.filename).name}:{frame.lineno}",file=sys.stderr)
            sys.exit(1)


if __name__=="__main__":main()
