"""Synthetic recipient-bound protected credential migration, staged only.

Separate Linux principals sign the migration authorization, rewrap the current
C9 generation and verify/import it. No live destination broker is activated.
"""
import argparse
import os
from pathlib import Path
import pwd
import grp
import secrets
import stat
import subprocess
import sys
import tempfile
import traceback

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c3_gate as g
from deployment import phase21c4_qualification as q4
from deployment import phase21c5_events as e
from deployment import phase21c6_openbao as c6
from deployment import phase21c7_recovery as c7
from deployment import phase21c9_protected as c9

require=b.require
MODULE="deployment.phase21c10_migration"
AUTH_UID=11221
DEST_UID=11222
MAX=4*c9.LIMIT
ANCHOR_FIELDS=("classification","epoch","transfer_id","source_host","destination_host","generation",
               "source_ticket_pin","checkpoint_pin","binding_sha256","source_envelope_sha256",
               "source_recipient_pin","destination_recipient_pin","authority_pin","source_signer_pin","destination_signer_pin")
REQ_FIELDS=("classification","anchor_pin","epoch","transfer_id","source_ticket_pin","checkpoint_pin",
            "binding_sha256","source_envelope_sha256","destination_recipient_pin")
EXPORT_FIELDS=("classification","request_pin","anchor_pin","epoch","transfer_id","destination_recipient_pin",
               "ciphertext_sha256","checkpoint_pin","binding_sha256")
APPROVAL_FIELDS=("classification","request_pin","export_pin","anchor_pin","epoch","ciphertext_sha256","destination_recipient_pin")
STAGE_FIELDS=("classification","approval_pin","export_pin","request_pin","anchor_pin","epoch",
              "ciphertext_sha256","binding_sha256","destination_recipient_pin","checkpoint_pin",
              "activation_authorized")
SOURCE_PATHS=(*c9.SOURCE_PATHS,"deployment/phase21c10_migration.py")
CASES=(
    "distinct_unassigned_migration_principals",
    "separate_recovery_ed25519_authority",
    "destination_generated_unique_recipient_key",
    "source_destination_private_keys_denied_crosswise",
    "recovery_authority_cannot_read_custody_keys",
    "destination_cannot_read_source_envelope",
    "exact_current_anchor_pinned",
    "signed_request_current_generation",
    "unsigned_request_denied",
    "signed_stale_checkpoint_denied",
    "signed_wrong_destination_denied",
    "stale_source_ciphertext_denied",
    "interrupted_source_export_not_published",
    "source_export_resumed_exactly_once",
    "source_export_replay_byte_identical",
    "source_rewrap_distinct_ciphertext",
    "source_signed_export_receipt_verified",
    "source_recipient_cannot_open_transfer",
    "destination_requires_final_approval",
    "independent_final_approval_verified",
    "approval_signature_tamper_denied",
    "ciphertext_tamper_denied",
    "wrong_approval_pin_denied",
    "destination_wrong_key_denied",
    "interrupted_destination_import_not_published",
    "destination_current_import_staged",
    "signed_destination_proof_verified",
    "destination_replay_byte_identical",
    "conflicting_approved_transfer_denied",
    "destination_staged_storage_encrypted_only",
    "destination_no_activation_authority",
    "source_broker_remains_current",
    "source_retired_token_still_denied",
    "source_checkpoint_unchanged",
    "no_private_material_in_public_protocol"
)

def pin(x):return g.pin(x) and x!=o.ZERO

def public(root,name):return root/"public"/("c10-"+name)

def folder(root,role):
    return root/{"source":"key-custody","destination":"migration-destination","authority":"migration-authority"}[role]

def signer(root,role):
    return folder(root,role)/"migration-signing"

def anchor(root):
    path=public(root,"anchor.json")
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o444,"unsafe anchor")
    return validate_anchor(g.strict(o.regular(path,16384)))

def validate_anchor(row):
    require(type(row) is dict and set(row)==set(ANCHOR_FIELDS),"anchor inventory")
    require(row["classification"]=="QE21C10_STAGED_MIGRATION_ANCHOR_V1"
            and type(row["epoch"]) is int and row["epoch"]==1
            and type(row["generation"]) is int and row["generation"]==2
            and o.hexval(row["transfer_id"],32)
            and row["source_host"]=="fixture-host-a" and row["destination_host"]=="fixture-host-b",
            "anchor classification")
    pins=[row[k] for k in ANCHOR_FIELDS if k.endswith("_pin") or k.endswith("_sha256")]
    require(all(pin(x) for x in pins) and len(set(pins))==len(pins),"anchor pins")
    return row

def anchor_pin(a):return b.sha(b.encoded(a))

def request_body(a):
    return {"classification":"QE21C10_STAGED_MIGRATION_REQUEST_V1","anchor_pin":anchor_pin(a),
            **{k:a[k] for k in REQ_FIELDS if k not in ("classification","anchor_pin")}}

def export_body(a,request,ciphertext_pin):
    require(pin(ciphertext_pin) and ciphertext_pin!=a["source_envelope_sha256"],"invalid transfer ciphertext")
    return {"classification":"QE21C10_RECIPIENT_REWRAP_V1","request_pin":request["sha256"],
            "anchor_pin":anchor_pin(a),"epoch":a["epoch"],"transfer_id":a["transfer_id"],
            "destination_recipient_pin":a["destination_recipient_pin"],"ciphertext_sha256":ciphertext_pin,
            "checkpoint_pin":a["checkpoint_pin"],"binding_sha256":a["binding_sha256"]}

def approval_body(a,req,export):
    return {"classification":"QE21C10_STAGED_IMPORT_APPROVAL_V1","request_pin":req["sha256"],"export_pin":export["sha256"],
            "anchor_pin":anchor_pin(a),"epoch":a["epoch"],"ciphertext_sha256":export["ciphertext_sha256"],
            "destination_recipient_pin":a["destination_recipient_pin"]}

def stage_body(a,req,export,approval):
    return {"classification":"QE21C10_DESTINATION_STAGED_NOT_ACTIVE_V1","approval_pin":approval["sha256"],
            "export_pin":export["sha256"],"request_pin":req["sha256"],"anchor_pin":anchor_pin(a),
            "epoch":a["epoch"],"ciphertext_sha256":export["ciphertext_sha256"],"binding_sha256":a["binding_sha256"],
            "destination_recipient_pin":a["destination_recipient_pin"],"checkpoint_pin":a["checkpoint_pin"],
            "activation_authorized":False}

def checked(pub,row,fields,expected):
    require(o.verify_signed(pub,row,fields)==expected,"signed record not exact")
    return row

def keys(root,a):
    result={name:public(root,name+".pem") for name in ("authority","source","destination")}
    for name,path in result.items():
        require(b.sha(o.regular(path,8192))==a[{"authority":"authority_pin","source":"source_signer_pin","destination":"destination_signer_pin"}[name]],"migration trust pin")
    return result

def validate_request(a,pubs,req):
    return checked(pubs["authority"],req,REQ_FIELDS,request_body(a))

def validate_export(a,pubs,req,export,raw):
    validate_request(a,pubs,req)
    require(0<len(raw)<=c9.LIMIT,"transfer ciphertext size")
    checked(pubs["source"],export,EXPORT_FIELDS,export_body(a,req,b.sha(raw)))
    c9.envelope_profile(raw)

def validate_approval(a,pubs,req,export,approval,expected_pin):
    require(pin(expected_pin) and approval["sha256"]==expected_pin,"external approval pin mismatch")
    return checked(pubs["authority"],approval,APPROVAL_FIELDS,approval_body(a,req,export))

def source_exact(a,ticket,raw):
    require(ticket["generation"]==a["generation"] and ticket["sha256"]==a["source_ticket_pin"]
            and ticket["checkpoint_pin"]==a["checkpoint_pin"] and ticket["binding_sha256"]==a["binding_sha256"]
            and ticket["envelope_sha256"]==a["source_envelope_sha256"]==b.sha(raw)
            and ticket["recipient_pin"]==a["source_recipient_pin"],"source not currently authorized")

def publish(path,raw,crash=False):
    """One durable publication; caller holds local role lock."""
    require(not path.exists() and not path.is_symlink(),"committed state exists")
    stage=path.with_name("."+path.name+".pending")
    if stage.exists() or stage.is_symlink():
        require(stage.is_file() and not stage.is_symlink(),"invalid staging object")
        stage.unlink()
    fd=os.open(stage,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    if crash:os._exit(97)
    require(not path.exists(),"committed state appeared")
    os.replace(stage,path)
    fd=os.open(path.parent,os.O_DIRECTORY|os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)

def state_read(path):
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o600,"invalid private state")
    return g.strict(o.regular(path,MAX))

def init_role(root,role):
    d=signer(root,role);d.mkdir(mode=0o700);o.keypair(d)
    (folder(root,role)/"migration.lock").touch(mode=0o600)
    if role=="destination":
        p=folder(root,role)
        c9.run_ssl("req","-x509","-newkey","rsa:3072","-nodes","-days","1","-subj","/CN=QE21C10-recipient",
                   "-keyout",p/"recipient.key","-out",p/"recipient.pem")
        (p/"recipient.key").chmod(0o600)
        c9.run_ssl("genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:3072","-out",p/"wrong.key")
        (p/"wrong.key").chmod(0o600)

def export_current(root,req,raw,crash=False):
    a=anchor(root);pubs=keys(root,a);validate_request(a,pubs,req)
    p=folder(root,"source")
    with o.locked(p/"migration.lock"),o.locked(p/"lock",shared=True):
        source_exact(a,c9.current_ticket(root),raw)
        cert,key=c9.private_key_ready(root)
        destination=public(root,"recipient.pem")
        require(c9.recipient_pin(destination)==a["destination_recipient_pin"],"destination identity mismatch")
        path=p/"migration-export.json"
        if path.exists():
            old=state_read(path)
            require(set(old)=={"request","export","ciphertext"} and old["request"]==req,"conflicting export")
            validate_export(a,pubs,req,old["export"],c9.decode(old["ciphertext"]))
            return old
        plaintext=c9.open_envelope(raw,cert,key)
        files=c9.payload_files(plaintext,2)
        require(e.digest(g.binding(g.strict(files["binding.json"])))==a["binding_sha256"],"source binding mismatch")
        rewrapped=c9.envelope(plaintext,destination);c9.envelope_profile(rewrapped)
        del plaintext,files
        result={"request":req,"export":o.signed(signer(root,"source"),export_body(a,req,b.sha(rewrapped))),
                "ciphertext":c9.encode(rewrapped)}
        publish(path,b.encoded(result),crash)
        return result

def validated_transfer(a,pubs,obj):
    require(type(obj) is dict and set(obj)=={"request","export","ciphertext"},"transfer inventory")
    raw=c9.decode(obj["ciphertext"])
    validate_export(a,pubs,obj["request"],obj["export"],raw)
    return raw

def stage_current(root,obj,approval,expected_pin,crash=False,wrong_key=False):
    a=anchor(root);pubs=keys(root,a);raw=validated_transfer(a,pubs,obj)
    req,export=obj["request"],obj["export"]
    validate_approval(a,pubs,req,export,approval,expected_pin)
    p=folder(root,"destination")
    cert=public(root,"recipient.pem");key=p/("wrong.key" if wrong_key else "recipient.key")
    require(c9.recipient_pin(cert)==a["destination_recipient_pin"],"destination certificate mismatch")
    st=key.lstat()
    require(st.st_uid==DEST_UID and stat.S_IMODE(st.st_mode)==0o600 and stat.S_ISREG(st.st_mode),"recipient key boundary")
    with o.locked(p/"migration.lock"):
        path=p/"migration-staged.json"
        if path.exists():
            old=state_read(path)
            require(old["transfer"]==obj and old["approval"]==approval,"conflicting staged transfer")
            checked(pubs["destination"],old["stage"],STAGE_FIELDS,stage_body(a,req,export,approval))
            return old["stage"]
        plaintext=c9.open_envelope(raw,cert,key)
        files=c9.payload_files(plaintext,2)
        binding,*_=c9.material(root,files)
        require(e.digest(binding)==a["binding_sha256"],"destination material mismatch")
        del plaintext,files,binding,_
        stage=o.signed(signer(root,"destination"),stage_body(a,req,export,approval))
        publish(path,b.encoded({"transfer":obj,"approval":approval,"stage":stage}),crash)
        return stage

def input_obj():
    raw=sys.stdin.buffer.read(MAX+1);require(0<len(raw)<=MAX,"input bound")
    return g.strict(raw)

def output(obj):sys.stdout.buffer.write(b.encoded(obj))

def child(action,root,params):
    from deployment.phase21_process_isolation import identity,deny_file,deny_directory
    roles={"init-source":"source","init-destination":"destination","init-authority":"authority",
           "sign-request":"authority","sign-test-request":"authority","approve":"authority",
           "export":"source","source-test-conflict":"source","source-wrong-recipient":"source","stage":"destination",
           "source-deny":"source","destination-deny":"destination","authority-deny":"authority"}
    role=roles[action]
    uid={"source":c9.KEY_UID,"destination":DEST_UID,"authority":AUTH_UID}[role]
    q4.isolated();identity(os.getpid(),uid)
    if action.startswith("init-"):init_role(root,role);return
    if action.endswith("-deny"):
        for other in ("source","destination","authority"):
            if other!=role:
                deny_directory(folder(root,other));deny_file(signer(root,other)/"key.pem")
                if other!="authority":deny_file(folder(root,other)/"recipient.key")
        if role!="source":deny_file(c9.protected_file(root))
        return
    a=anchor(root);pubs=keys(root,a)
    if action=="sign-request":output(o.signed(signer(root,role),request_body(a)))
    elif action=="sign-test-request":
        # Fixture-only signed negative vectors, never an operational signing API.
        obj=input_obj();require(set(obj)==set(REQ_FIELDS),"negative request schema")
        output(o.signed(signer(root,role),obj))
    elif action=="approve":
        obj=input_obj();validated_transfer(a,pubs,obj)
        output(o.signed(signer(root,role),approval_body(a,obj["request"],obj["export"])))
    elif action=="export":
        obj=input_obj();require(set(obj)=={"request","ciphertext"},"export input")
        output(export_current(root,obj["request"],c9.decode(obj["ciphertext"]),params==["crash"]))
    elif action=="source-test-conflict":
        # Create a correctly signed conflicting synthetic vector only to test the
        # destination journal's independent one-publication fence.
        obj=input_obj();req=obj["request"];validate_request(a,pubs,req)
        raw=c9.decode(obj["ciphertext"]);source_exact(a,c9.current_ticket(root),raw)
        cert,key=c9.private_key_ready(root)
        wrapped=c9.envelope(c9.open_envelope(raw,cert,key),public(root,"recipient.pem"))
        output({"request":req,"export":o.signed(signer(root,role),export_body(a,req,b.sha(wrapped))),
                "ciphertext":c9.encode(wrapped)})
    elif action=="source-wrong-recipient":
        obj=input_obj();raw=validated_transfer(a,pubs,obj);cert,key=c9.private_key_ready(root)
        try:c9.open_envelope(raw,cert,key)
        except ValueError:return
        raise ValueError("source recipient opened rewrapped envelope")
    elif action=="stage":
        obj=input_obj();require(set(obj)=={"transfer","approval","approval_pin"},"stage input")
        output(stage_current(root,obj["transfer"],obj["approval"],obj["approval_pin"],
                             params==["crash"],params==["wrong-key"]))

def source_hashes():
    base=Path(__file__).resolve().parents[1]
    return {p:b.sha((base/p).read_bytes()) for p in SOURCE_PATHS}

def records_check(parent,records):
    require(set(records)=={"anchor","request","export","approval","stage","public_keys"},"public record inventory")
    a=validate_anchor(records["anchor"]);req=records["request"];ex=records["export"];ap=records["approval"];stage=records["stage"]
    require(a["source_ticket_pin"]==parent["current_ticket_pin"] and a["checkpoint_pin"]==parent["checkpoint_pin"]
            and a["binding_sha256"]==parent["replacement_binding_sha256"] and a["source_envelope_sha256"]==parent["current_envelope_sha256"]
            and a["source_recipient_pin"]==parent["recipient_certificate_pin"] and a["authority_pin"]!=parent["authority_public_key_pin"],"parent anchor mismatch")
    require(set(records["public_keys"])=={"authority","source","destination"},"public signing key inventory")
    with tempfile.TemporaryDirectory() as d:
        pubs={}
        for name,pem in records["public_keys"].items():
            raw=pem.encode("ascii");require(0<len(raw)<=8192 and b"BEGIN PUBLIC KEY" in raw,"public key shape")
            path=Path(d)/name;path.write_bytes(raw);pubs[name]=path
            require(b.sha(raw)==a[{"authority":"authority_pin","source":"source_signer_pin","destination":"destination_signer_pin"}[name]],"public signer pin")
        validate_request(a,pubs,req)
        checked(pubs["source"],ex,EXPORT_FIELDS,export_body(a,req,ex["ciphertext_sha256"]))
        validate_approval(a,pubs,req,ex,ap,ap["sha256"])
        checked(pubs["destination"],stage,STAGE_FIELDS,stage_body(a,req,ex,ap))
    return records

def receipt(commit,parent,rows,records):
    require(rows==list(CASES),"incomplete migration cases")
    records_check(parent,records)
    return b.seal({"classification":"PHASE21C10_DISTINCT_UID_RECIPIENT_BOUND_STAGED_MIGRATION_FIXTURE_ONLY",
        "candidate_commit":commit,"source_sha256":source_hashes(),"case_count":len(rows),"cases":rows,
        "baseline_c9":parent,"baseline_c9_case_count":parent["case_count"],"baseline_c8_case_count":parent["baseline_c8_case_count"],
        "baseline_c7_case_count":parent["baseline_c7_case_count"],"public_archive_sha256":parent["public_archive_sha256"],
        **{k:parent[k] for k in ("trust_pin","checkpoint_pin","initial_binding_sha256","replacement_binding_sha256")},
        "protocol":records,"authority_uid":AUTH_UID,"destination_uid":DEST_UID,"source_custody_uid":c9.KEY_UID,
        "actual_recipient_rewrap":True,"actual_distinct_uid_destination_import":True,"actual_interrupted_exports_and_imports":True,
        "actual_signed_request_export_approval_stage":True,"actual_physical_cross_host_transfer":False,
        "destination_activation_authorized":False,"destination_live_broker_started":False,"actual_source_cutover":False,
        "independent_admin_or_hardware_custody":False,"production_disaster_recovery":False,
        "actual_private_key_exported":False,"actual_transfer_ciphertext_exported_from_fixture":False,
        "actual_c1_c2_vm_acceptance":False,"independent_execution_attestation":False,**b.AUTHORITY})

def verify(report,commit,report_pin,archive):
    b.candidate(commit)
    require(b.sha(b.encoded(report))==report_pin,"external report pin")
    parent=report["baseline_c9"]
    c9.verify(parent,commit,b.sha(b.encoded(parent)),archive)
    expected=receipt(commit,parent,list(CASES),report["protocol"])
    require(b.encoded(expected)==b.encoded(report),"report/source/scope mismatch")
    return b.seal({"classification":"PHASE21C10_PINNED_STAGED_MIGRATION_FIXTURE_VERIFIED_ONLY",
        "candidate_commit":commit,"report_pin":report_pin,"case_count":len(CASES),"baseline_c9_cases":len(c9.CASES),
        "baseline_c8_cases":len(c9.c8.CASES),"baseline_c7_cases":len(c7.CASES),
        "public_archive_sha256":parent["public_archive_sha256"],"stage_pin":report["protocol"]["stage"]["sha256"],
        "actual_physical_cross_host_transfer":False,"destination_activation_authorized":False,**b.AUTHORITY})

class Recovery(c9.Recovery):
    def __init__(self):
        super().__init__();self.migration_rows=[];self.records=None

    def check_migration(self,name,condition=True):
        require(condition and len(self.migration_rows)<len(CASES) and CASES[len(self.migration_rows)]==name,
                "C10 case failed: "+name)
        self.migration_rows.append(name)

    def execute_migration(self,role,action,*params,obj=None,expected=0):
        uid={"source":c9.KEY_UID,"destination":DEST_UID,"authority":AUTH_UID}[role]
        command=["/usr/bin/setpriv",f"--reuid={uid}",f"--regid={uid}","--clear-groups",
                 "--inh-caps=-all","--ambient-caps=-all","--bounding-set=-all","--no-new-privs","--",
                 sys.executable,"-B","-m",MODULE,action,str(self.root),*map(str,params)]
        env=dict(q4.ENV,HOME=str(folder(self.root,role)),PYTHONPATH=str(self.f.source))
        r=subprocess.run(command,cwd=self.f.source,env=env,umask=0o077,input=None if obj is None else b.encoded(obj),
                         capture_output=True,timeout=30)
        require(r.returncode==expected,"migration "+action+" failed: "+str(r.returncode)+" "+r.stderr.decode("ascii",errors="replace")[-300:])
        return g.strict(r.stdout) if r.stdout else None

    def exercise(self,checkpoint,binding,proxy,admin,old_token,new_token,old_back,new_back,other_back,
                 old_front,new_front,custodian,auditor,v1,v2,serial,private):
        super().exercise(checkpoint,binding,proxy,admin,old_token,new_token,old_back,new_back,other_back,
                         old_front,new_front,custodian,auditor,v1,v2,serial,private)
        from deployment.phase21_process_isolation import proc_status
        from deployment.phase21_transport_identity import front_request
        root=self.root;run=self.execute_migration;check=self.check_migration
        uids={AUTH_UID,DEST_UID}
        require(len(uids)==2 and not uids.intersection({c9.KEY_UID,c7.BROKER_UID,c7.BAO_UID,*self.f.uids.values()}),"migration UID collision")
        for uid in uids:
            for lookup in (pwd.getpwuid,grp.getgrgid):
                try:lookup(uid)
                except KeyError:pass
                else:raise ValueError("migration UID assigned")
        for p in Path("/proc").iterdir():
            if p.name.isdigit():
                try:s=proc_status(int(p.name))
                except FileNotFoundError:continue
                require(not uids.intersection(map(int,s["Uid"].split()+s["Gid"].split())),"migration UID in use")
        for role,uid in (("authority",AUTH_UID),("destination",DEST_UID)):
            d=folder(root,role);d.mkdir(mode=0o700);os.chown(d,uid,uid)
        check("distinct_unassigned_migration_principals")
        for role in ("source","authority","destination"):
            run(role,"init-"+role)
            p=public(root,role+".pem");p.write_bytes((signer(root,role)/"public.pem").read_bytes());p.chmod(0o444)
        pubs={role:public(root,role+".pem") for role in ("source","authority","destination")}
        pins={role:b.sha(p.read_bytes()) for role,p in pubs.items()}
        check("separate_recovery_ed25519_authority",len(set(pins.values())|{self.signer})==4)
        cert=public(root,"recipient.pem");cert.write_bytes((folder(root,"destination")/"recipient.pem").read_bytes());cert.chmod(0o444)
        dest_pin=c9.recipient_pin(cert)
        check("destination_generated_unique_recipient_key",dest_pin!=self.recipient)
        run("source","source-deny");run("destination","destination-deny")
        check("source_destination_private_keys_denied_crosswise")
        run("authority","authority-deny");check("recovery_authority_cannot_read_custody_keys")
        run("destination","destination-deny");check("destination_cannot_read_source_envelope")
        a=validate_anchor({"classification":"QE21C10_STAGED_MIGRATION_ANCHOR_V1","epoch":1,
            "transfer_id":secrets.token_hex(16),"source_host":"fixture-host-a","destination_host":"fixture-host-b",
            "generation":2,"source_ticket_pin":self.current["sha256"],"checkpoint_pin":checkpoint,
            "binding_sha256":binding,"source_envelope_sha256":self.current["envelope_sha256"],
            "source_recipient_pin":self.recipient,"destination_recipient_pin":dest_pin,"authority_pin":pins["authority"],
            "source_signer_pin":pins["source"],"destination_signer_pin":pins["destination"]})
        p=public(root,"anchor.json");p.write_bytes(b.encoded(a));p.chmod(0o444)
        raw=c9.protected_file(root).read_bytes()
        source_exact(anchor(root),self.current,raw)
        check("exact_current_anchor_pinned",self.f.checkpoint()["sha256"]==checkpoint)
        req=run("authority","sign-request");validate_request(a,pubs,req)
        check("signed_request_current_generation")
        def exp(request,ciphertext=raw,expected=0,*params):
            return run("source","export",*params,obj={"request":request,"ciphertext":c9.encode(ciphertext)},expected=expected)
        exp(dict(req,signature="0"*128),raw,1);check("unsigned_request_denied")
        stale=run("authority","sign-test-request",obj=dict(request_body(a),checkpoint_pin=self.old_checkpoint))
        exp(stale,raw,1);check("signed_stale_checkpoint_denied")
        wrong=run("authority","sign-test-request",obj=dict(request_body(a),destination_recipient_pin=self.recipient))
        exp(wrong,raw,1);check("signed_wrong_destination_denied")
        retired=(self.issuer/"protected-old.cms").read_bytes()
        exp(req,retired,1);check("stale_source_ciphertext_denied")
        sp=folder(root,"source")/"migration-export.json"
        exp(req,raw,97,"crash")
        check("interrupted_source_export_not_published",not sp.exists() and sp.with_name("."+sp.name+".pending").is_file())
        transfer=exp(req);check("source_export_resumed_exactly_once",sp.is_file())
        check("source_export_replay_byte_identical",transfer==exp(req) and not sp.with_name("."+sp.name+".pending").exists())
        wrapped=validated_transfer(a,pubs,transfer)
        check("source_rewrap_distinct_ciphertext",wrapped!=raw and all(x.encode() not in wrapped for x in private))
        check("source_signed_export_receipt_verified")
        run("source","source-wrong-recipient",obj=transfer);check("source_recipient_cannot_open_transfer")
        def stage(approval,transfer=transfer,expected=0,pin=None,*params):
            return run("destination","stage",*params,obj={"transfer":transfer,"approval":approval,
                "approval_pin":pin or approval.get("sha256",o.ZERO)},expected=expected)
        stage({},transfer,1);check("destination_requires_final_approval")
        approval=run("authority","approve",obj=transfer)
        validate_approval(a,pubs,req,transfer["export"],approval,approval["sha256"])
        check("independent_final_approval_verified")
        stage(dict(approval,signature="0"*128),transfer,1);check("approval_signature_tamper_denied")
        tampered=dict(transfer,ciphertext=c9.encode(wrapped[:-1]+bytes([wrapped[-1]^1])))
        stage(approval,tampered,1);check("ciphertext_tamper_denied")
        stage(approval,transfer,1,b.sha(b"wrong externally supplied approval"));check("wrong_approval_pin_denied")
        stage(approval,transfer,1,None,"wrong-key");check("destination_wrong_key_denied")
        dp=folder(root,"destination")/"migration-staged.json"
        stage(approval,transfer,97,None,"crash")
        check("interrupted_destination_import_not_published",not dp.exists() and dp.with_name("."+dp.name+".pending").is_file())
        proof=stage(approval);check("destination_current_import_staged",dp.is_file() and not dp.with_name("."+dp.name+".pending").exists())
        checked(pubs["destination"],proof,STAGE_FIELDS,stage_body(a,req,transfer["export"],approval))
        check("signed_destination_proof_verified")
        check("destination_replay_byte_identical",proof==stage(approval))
        conflict=run("source","source-test-conflict",obj={"request":req,"ciphertext":c9.encode(raw)})
        require(conflict!=transfer,"conflicting negative vector not distinct")
        competing=run("authority","approve",obj=conflict)
        stage(competing,conflict,1);check("conflicting_approved_transfer_denied",proof==stage(approval))
        disk=dp.read_bytes()
        check("destination_staged_storage_encrypted_only",all(x.encode() not in disk for x in private)
              and b"-----BEGIN PRIVATE KEY-----" not in disk and set(g.strict(disk))=={"transfer","approval","stage"})
        check("destination_no_activation_authority",proof["activation_authorized"] is False)
        status,data=front_request(new_front[0],"GET",c6.DATA)
        check("source_broker_remains_current",status==200 and data=={"fixture":v2,"version":2} and self.protected_process.poll() is None)
        self.api("GET",c6.DATA,old_token,ctx=new_back[0],want=(403,))
        check("source_retired_token_still_denied")
        check("source_checkpoint_unchanged",self.f.checkpoint()["sha256"]==checkpoint and g.strict(c9.state(root).read_bytes())==self.current)
        self.records={"anchor":a,"request":req,"export":transfer["export"],"approval":approval,"stage":proof,
                      "public_keys":{k:p.read_text() for k,p in pubs.items()}}
        check("no_private_material_in_public_protocol",all(x.encode() not in b.encoded(self.records) for x in private)
              and b"PRIVATE KEY" not in b.encoded(self.records) and c9.encode(wrapped).encode() not in b.encoded(self.records))

    def receipt(self,commit,baseline,initial,replacement,trust,checkpoint,archive_pin):
        parent=super().receipt(commit,baseline,initial,replacement,trust,checkpoint,archive_pin)
        return receipt(commit,parent,self.migration_rows,self.records)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action");p.add_argument("params",nargs="*")
    p.add_argument("--commit");p.add_argument("--binary",type=Path);p.add_argument("--output",type=Path)
    p.add_argument("--archive",type=Path);p.add_argument("--report",type=Path);p.add_argument("--report-pin")
    args=p.parse_args()
    if args.action=="qualify":
        require(args.binary is not None and not args.output.exists() and not args.archive.exists(),"fresh outputs required")
        report=c7.qualify(args.commit,args.binary,args.output,args.archive,Recovery())
        print(b.canonical({"classification":report["classification"],"case_count":report["case_count"],
            "baseline_c9":report["baseline_c9_case_count"],"baseline_c8":report["baseline_c8_case_count"],
            "baseline_c7":report["baseline_c7_case_count"]}).decode())
    elif args.action=="verify":
        result=verify(g.strict(o.regular(args.report,MAX)),args.commit,args.report_pin,args.archive)
        b.write_new(args.output,b.encoded(result));print(b.canonical(result).decode())
    else:
        try:child(args.action,Path(args.params[0]),args.params[1:])
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
            frame=traceback.extract_tb(exc.__traceback__)[-1]
            print(f"{args.action}: {type(exc).__name__} at {Path(frame.filename).name}:{frame.lineno}",file=sys.stderr)
            sys.exit(1)

if __name__=="__main__":main()
