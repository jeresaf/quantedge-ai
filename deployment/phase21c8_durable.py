"""Disposable persistent native OpenBao restart and cold recovery fixture.

No external credential, endpoint, provider data, trading or production
deployment. Cold snapshots stay private inside the trusted root supervisor;
only a report, snapshot manifest hashes and public signed audit archive leave.
"""
import argparse
import base64
import http.client
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import signal
import stat
import subprocess
import tempfile
import time

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c3_gate as g
from deployment import phase21c5_events as e
from deployment import phase21c6_openbao as c6
from deployment import phase21c6_hosted as h6
from deployment import phase21c7_recovery as c7

require=b.require
SOURCE_PATHS=(*c7.SOURCE_PATHS,"deployment/phase21c8_durable.py")
MAX_FILES=8192
MAX_BYTES=128*1024*1024
MAX_FILE=32*1024*1024
CASES=(
    "persistent_native_storage_configured", "pre_rotation_graceful_stop",
    "pre_rotation_cold_backup_pinned", "pre_rotation_restart_sealed",
    "pre_rotation_restart_unsealed", "durable_active_broker_admitted",
    "native_sigkill_actual", "native_down_gateway_denied", "native_down_custodian_write_denied",
    "native_down_auditor_denied", "native_restart_initialized_sealed",
    "sealed_native_gateway_denied", "sealed_broker_gateway_denied",
    "sealed_broker_write_denied", "wrong_unseal_rejected", "correct_unseal_existing_store",
    "restart_native_version_exact", "restart_retired_bearer_denied_replacement_cert",
    "restart_retired_bearer_denied_other_cert", "restart_retired_native_login_denied",
    "restart_revoked_serial_persisted", "restart_native_policy_persisted",
    "restart_broker_gateway_admitted", "restart_unrelated_auditor_admitted",
    "restart_checkpoint_exact", "native_storage_and_backup_custody_denied",
    "final_graceful_stop", "final_cold_backup_pinned", "private_fixture_values_not_in_cold_backup", "stale_backup_current_authority_denied",
    "tampered_backup_restore_denied", "unexpected_backup_entry_denied",
    "stale_backup_test_clone_restored", "stale_restart_initialized_sealed",
    "stale_restart_unsealed", "stale_native_old_bearer_reappeared",
    "stale_native_replacement_bearer_denied", "stale_broker_gateway_denied",
    "stale_broker_custodian_write_denied", "stale_broker_auditor_denied",
    "stale_native_version_unchanged", "stale_clone_graceful_stop",
    "exact_current_backup_fresh_restore", "restored_native_initialized_sealed",
    "restored_sealed_broker_write_denied", "restored_native_unsealed",
    "restored_native_version_exact", "restored_retired_bearer_denied",
    "restored_retired_native_login_denied", "restored_revoked_serial_persisted",
    "restored_native_policy_persisted", "restored_broker_gateway_admitted",
    "restored_broker_stale_cas_denied", "restored_auditor_admitted",
    "restored_checkpoint_exact", "native_generation_and_checkpoint_continuity",
)


def relative(path):
    """Strict portable storage paths, never absolute, symlink or dot traversal."""
    require(type(path) is str and 0<len(path)<=512 and not path.startswith("/") and
            all(re.fullmatch(r"[A-Za-z0-9_.+=@:-]{1,200}",part) and part not in (".","..")
                for part in path.split("/")) and str(PurePosixPath(path))==path,"invalid store path")
    return path


def inventory(root):
    """Cold bounded inventory; directories also included, hard links rejected."""
    st=root.lstat()
    require(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode),"regular store directory required")
    rows=[];total=0
    for base,dirs,files in os.walk(root,followlinks=False):
        for name in sorted(dirs+files):
            p=Path(base)/name
            rel=relative(p.relative_to(root).as_posix())
            st=p.lstat()
            require(len(rows)<MAX_FILES,"store inventory limit")
            if stat.S_ISDIR(st.st_mode):
                rows.append({"path":rel,"kind":"directory"})
            else:
                require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<=st.st_size<=MAX_FILE,
                        "unsafe store member")
                total+=st.st_size
                require(total<=MAX_BYTES,"store byte limit")
                raw=p.read_bytes()
                require(len(raw)==st.st_size,"store member changed")
                rows.append({"path":rel,"kind":"file","size":len(raw),"sha256":b.sha(raw)})
    require(any(row["kind"]=="file" for row in rows),"empty store")
    return sorted(rows,key=lambda row:row["path"])


def manifest(root,checkpoint,binding,generation):
    require(g.pin(checkpoint) and checkpoint!=o.ZERO and g.pin(binding) and binding!=o.ZERO and
            type(generation) is int and generation in (1,2),"snapshot authority invalid")
    return b.seal({"classification":"PRIVATE_COLD_NATIVE_RAFT_STORE_FIXTURE_ONLY","generation":generation,
                   "checkpoint_pin":checkpoint,"binding_sha256":binding,"entries":inventory(root)})


def clone(source,target,rows,uid=None):
    """Fresh bounded copy and exact inventory check before ownership/publication."""
    require(not target.exists() and not target.is_symlink(),"restore target not fresh")
    target.mkdir(mode=0o700)
    try:
        for row in rows:
            rel=relative(row["path"]);src=source/rel;dst=target/rel
            if row["kind"]=="directory":
                require(stat.S_ISDIR(src.lstat().st_mode),"source directory changed")
                dst.mkdir(mode=0o700)
            else:
                st=src.lstat()
                require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size==row["size"],
                        "source file changed")
                raw=src.read_bytes()
                require(len(raw)==row["size"] and b.sha(raw)==row["sha256"],"source bytes changed")
                b.write_new(dst,raw)
                dst.chmod(0o600)
                with dst.open("rb") as fd:os.fsync(fd.fileno())
        require(inventory(target)==rows,"copied store inventory mismatch")
        # Flush directories bottom-up before publishing the cold restore.
        directories=[target/r["path"] for r in rows if r["kind"]=="directory"]
        for p in sorted(directories+[target],key=lambda x:len(x.parts),reverse=True):
            fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(fd)
            finally:os.close(fd)
        if uid is not None:
            for row in rows:os.chown(target/row["path"],uid,uid)
            os.chown(target,uid,uid)
    except BaseException:
        shutil.rmtree(target)
        raise


def snapshot(source,destination,checkpoint,binding,generation):
    require(not destination.exists() and not destination.is_symlink(),"snapshot target exists")
    value=manifest(source,checkpoint,binding,generation)
    destination.mkdir(mode=0o700)
    try:
        clone(source,destination/"store",value["entries"])
        require(manifest(source,checkpoint,binding,generation)==value,"cold source changed")
        p=destination/"manifest.json"
        b.write_new(p,b.encoded(value))
        p.chmod(0o600)
        with p.open("rb") as fd:os.fsync(fd.fileno())
        for directory in (destination,destination.parent):
            fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(fd)
            finally:os.close(fd)
        return b.sha(b.encoded(value))
    except BaseException:
        shutil.rmtree(destination)
        raise


def verify_snapshot(source,pin,checkpoint,binding,generation):
    require(source.is_dir() and not source.is_symlink() and
            {p.name for p in source.iterdir()}=={"store","manifest.json"},"snapshot inventory")
    raw=o.regular(source/"manifest.json",4*1024*1024)
    require(g.pin(pin) and b.sha(raw)==pin,"snapshot external pin mismatch")
    value=g.strict(raw)
    expected=manifest(source/"store",checkpoint,binding,generation)
    require(raw==b.encoded(expected) and value==expected,"snapshot state/authority mismatch")
    return value


def restore(source,target,pin,checkpoint,binding,generation,uid=None):
    value=verify_snapshot(source,pin,checkpoint,binding,generation)
    require(not target.exists() and not target.is_symlink(),"restore destination already exists")
    # Private staging beneath same filesystem, then rename only verified bytes.
    with tempfile.TemporaryDirectory(prefix=".qe-cold-",dir=target.parent) as tmp:
        staged=Path(tmp)/"verified"
        clone(source/"store",staged,value["entries"],uid)
        # Supervisor is sole writer to the destination namespace while native
        # is stopped; no competing process can select a different target.
        require(not target.exists() and not target.is_symlink(),"restore destination appeared")
        os.rename(staged,target)
        fd=os.open(target.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)
    return value


class DurableGuard:
    """Current actual native version, least privilege and retired bearer proof.

    A probe read is permitted only after the signed gate and material checks.
    It is distinct from the caller's operation, never a write. This fixture's
    pinned data version is 2; no general production freshness claim is made.
    """
    def __init__(self,root,server,material,call=None):
        self.root=root
        self.server=server
        self.material=material
        self.call=call
    def __call__(self,active):
        try:
            if not self.material(active):return False
            if self.call is None:
                from deployment.phase21_openbao_fixture import call
            else:call=self.call
            ctx,token=self.server.upstream["gateway"]
            status,obj=call(ctx,"GET",c6.DATA,token)
            if status!=200 or obj["data"]["metadata"]["version"]!=2:return False
            if call(ctx,"GET",c6.META,token)[0]!=403:return False
            old=c7.read_token(c7.bundle(self.root,1)/"gateway.token",c7.BROKER_UID)
            return call(ctx,"GET",c6.DATA,old)[0]==403
        except (OSError,http.client.HTTPException,ValueError,KeyError,TypeError,UnicodeError):
            return False


def source_hashes():
    root=Path(__file__).resolve().parents[1]
    return {p:b.sha((root/p).read_bytes()) for p in SOURCE_PATHS}


def receipt(commit,baseline,rows,initial,replacement,trust,checkpoint,archive_pin,old_snapshot,new_snapshot):
    return b.seal({"classification":"PHASE21C8_DISTINCT_UID_NATIVE_DURABLE_COLD_RESTORE_FIXTURE_ONLY",
                   "candidate_commit":commit,"baseline_c7_cases":baseline,"baseline_c7_case_count":len(baseline),
                   "cases":rows,"case_count":len(rows),"source_sha256":source_hashes(),
                   "initial_binding_sha256":initial,"replacement_binding_sha256":replacement,"trust_pin":trust,
                   "checkpoint_pin":checkpoint,"public_archive_sha256":archive_pin,"binary_sha256":h6.BINARY_PIN,
                   "pre_rotation_snapshot_manifest_sha256":old_snapshot,"current_snapshot_manifest_sha256":new_snapshot,
                   "broker_uid":c7.BROKER_UID,"openbao_uid":c7.BAO_UID,"actual_native_raft_store":True,
                   "actual_native_sigkill_count":1,"actual_native_graceful_stop_count":3,
                   "actual_native_restart_count":4,"actual_native_backup_restore":True,
                   "old_native_bearer_reappeared_in_stale_clone":True,"stale_native_clone_broker_access_denied":True,
                   "actual_current_restore_revocation_persisted":True,"actual_sealed_lifecycle":True,
                   "actual_tls13_mtls":True,"actual_cold_backup_bytes_exported":False,
                   "actual_cross_host_transfer":False,"production_protected_storage":False,
                   "production_disaster_recovery":False,"native_multi_node_ha":False,
                   "independent_admin_or_hardware_custody":False,"actual_c1_c2_vm_acceptance":False,
                   "independent_execution_attestation":False,"signed_rotation_events":3,
                   "signed_rotation_records":6,"distinct_recipient_verified":True,**b.AUTHORITY})


def verify(report,commit,pin,archive):
    b.candidate(commit)
    require(type(report) is dict and b.sha(b.encoded(report))==pin,"external report pin mismatch")
    require(report["cases"]==list(CASES) and report["baseline_c7_cases"]==list(c7.CASES),"case inventory")
    pins=[report[k] for k in ("initial_binding_sha256","replacement_binding_sha256","trust_pin","checkpoint_pin",
                            "public_archive_sha256","pre_rotation_snapshot_manifest_sha256","current_snapshot_manifest_sha256")]
    require(all(g.pin(x) and x!=o.ZERO for x in pins) and pins[0]!=pins[1] and pins[-2]!=pins[-1],"snapshot/report pins")
    expected=receipt(commit,list(c7.CASES),list(CASES),*pins)
    require(b.encoded(report)==b.encoded(expected),"source, scope or report mismatch")
    h6.validate_public(archive,pins[4],report)
    return b.seal({"classification":"PHASE21C8_PINNED_DISTINCT_UID_NATIVE_COLD_RESTORE_FIXTURE_VERIFIED_ONLY",
                   "candidate_commit":commit,"report_pin":pin,"public_archive_sha256":pins[4],
                   "native_cases":len(CASES),"baseline_c7_cases":len(c7.CASES),
                   "native_restarts":4,"native_sigkill_count":1,"actual_cross_host_transfer":False,
                   "independent_execution_attestation":False,**b.AUTHORITY})


class Recovery:
    def __init__(self):
        self.rows=[]
        self.native=None
        self.restarts=self.sigkills=self.graceful=0

    def check(self,name,condition=True):
        require(condition and len(self.rows)<len(CASES) and CASES[len(self.rows)]==name,"C8 case failed: "+name)
        self.rows.append(name)

    def storage(self,home):
        self.store=home/"raft-store"
        self.store.mkdir(mode=0o700)
        os.chown(self.store,c7.BAO_UID,c7.BAO_UID)
        self.check("persistent_native_storage_configured",self.store.stat().st_uid==c7.BAO_UID)
        return 'storage "raft" {\n path = "'+str(self.store)+'"\n node_id = "qe21c8-single"\n performance_multiplier = 1\n}\n'

    def configure(self,fixture,root,issuer,home,exe,config,admin_ctx,unseal,logs,native):
        self.f=fixture;self.root=root;self.issuer=issuer;self.home=home
        self.exe=exe;self.config=config;self.admin_ctx=admin_ctx;self.unseal=unseal
        self.logs=logs;self.native=native
        self.old_backup=issuer/"pre-rotation-backup"
        self.current_backup=issuer/"current-backup"

    def api(self,method,path,token=None,data=None,ctx=None,want=(200,204)):
        from deployment.phase21_openbao_fixture import call
        status,obj=call(self.admin_ctx if ctx is None else ctx,method,path,token,data)
        require(status in want,"C8 native status: "+method+" "+path+" "+str(status))
        return obj

    def stop(self,abrupt=False):
        require(self.native is not None and self.native.poll() is None,"native process not live")
        if abrupt:
            self.native.kill()
            require(self.native.wait(timeout=10)==-signal.SIGKILL,"native SIGKILL not observed")
            self.sigkills+=1
        else:
            self.native.terminate()
            require(self.native.wait(timeout=20) in (0,-signal.SIGTERM),"native graceful stop failed")
            self.graceful+=1

    def start(self):
        from deployment.phase21_process_isolation import launch,identity
        from deployment.phase21_openbao_fixture import call
        require(self.native is not None and self.native.poll() is not None,"native still running")
        log=(self.issuer/("native-restart-"+str(self.restarts))).open("wb");self.logs.append(log)
        self.native=launch(self.f.source,self.home,"openbao",[str(self.exe),"server","-config",str(self.config)],
                           stdin=subprocess.DEVNULL,stdout=log,stderr=log)
        self.restarts+=1
        for _ in range(200):
            require(self.native.poll() is None,"native restart exited")
            try:
                status,data=call(self.admin_ctx,"GET","/sys/health")
                if status in (200,501,503):
                    require(status==503 and data["initialized"] is True and data["sealed"] is True,
                            "restart did not retain initialized sealed store")
                    identity(self.native.pid,c7.BAO_UID)
                    return
            except (OSError,http.client.HTTPException):
                pass
            time.sleep(.1)
        raise ValueError("persistent native restart not ready")

    @staticmethod
    def wait_active(ctx):
        from deployment.phase21_openbao_fixture import call
        for _ in range(250):
            status,health=call(ctx,"GET","/sys/health")
            if status==200:
                require(health["initialized"] is True and health["sealed"] is False,"active native health mismatch")
                return
            require(status in (429,473,503),"unexpected native election status")
            time.sleep(.1)
        raise ValueError("native single-node Raft leader unavailable")

    def unseal_existing(self):
        require(self.api("PUT","/sys/unseal",data={"key":self.unseal})["sealed"] is False,"existing store not unsealed")
        self.wait_active(self.admin_ctx)

    def pre_rotation(self,checkpoint,binding):
        self.old_checkpoint=checkpoint;self.old_binding=binding
        self.stop()
        self.check("pre_rotation_graceful_stop")
        self.old_pin=snapshot(self.store,self.old_backup,checkpoint,binding,1)
        verify_snapshot(self.old_backup,self.old_pin,checkpoint,binding,1)
        self.check("pre_rotation_cold_backup_pinned")
        self.start()
        self.check("pre_rotation_restart_sealed")
        self.unseal_existing()
        self.check("pre_rotation_restart_unsealed")

    def exercise(self,checkpoint,binding,proxy,admin,old_token,new_token,old_back,new_back,other_back,
                 old_front,new_front,custodian,auditor,v1,v2,serial,private):
        from deployment.phase21_transport_identity import front_request
        from deployment.phase21_process_isolation import identity
        def front(name,ctx,status,path=c6.DATA,method="GET",payload=None,expected=None):
            actual,data=front_request(ctx,method,path,body=payload)
            self.check(name,actual==status and (expected is None or data==expected))
        def deny(name,ctx,path=c6.DATA,method="GET",payload=None):
            front(name,ctx,503,path,method,payload,{"error":"rotation unavailable"})
        def deny_write(name):
            deny(name,custodian[0],method="POST",payload={"cas":2,"fixture":v1})
        def native_version(token,ctx,value,version):
            obj=self.api("GET",c6.DATA,token,ctx=ctx,want=(200,))["data"]
            return obj["data"]=={"fixture":value} and obj["metadata"]["version"]==version
        def crl_serial():
            obj=self.api("GET","/auth/cert/crls/qe-fixture-backend",admin,want=(200,))
            return str(int(serial.split("=",1)[1],16)) in obj["data"]["serials"]
        def old_login():
            self.api("POST","/auth/cert/login",data={"name":"qe-gateway-old"},ctx=old_back[0],want=(400,403))
        def expect_reject(fn,path):
            try:fn()
            except (ValueError,OSError):require(not path.exists() and not path.is_symlink(),"rejected restore published destination")
            else:raise ValueError("unsafe restore admitted")
        expected={"fixture":v2,"version":2}
        front("durable_active_broker_admitted",new_front[0],200,expected=expected)
        self.stop(abrupt=True);self.check("native_sigkill_actual")
        deny("native_down_gateway_denied",new_front[0])
        deny_write("native_down_custodian_write_denied")
        deny("native_down_auditor_denied",auditor[0],c6.META)
        self.start();self.check("native_restart_initialized_sealed")
        self.api("GET",c6.DATA,new_token,ctx=new_back[0],want=(503,))
        self.check("sealed_native_gateway_denied")
        deny("sealed_broker_gateway_denied",new_front[0])
        deny_write("sealed_broker_write_denied")
        wrong=base64.b64encode(secrets.token_bytes(32)).decode();private.append(wrong)
        self.api("PUT","/sys/unseal",data={"key":wrong},want=(400,500))
        self.check("wrong_unseal_rejected",self.api("GET","/sys/health",want=(503,))["sealed"] is True)
        self.unseal_existing();self.check("correct_unseal_existing_store")
        self.check("restart_native_version_exact",native_version(new_token,new_back[0],v2,2))
        self.api("GET",c6.DATA,old_token,ctx=new_back[0],want=(403,));self.check("restart_retired_bearer_denied_replacement_cert")
        self.api("GET",c6.DATA,old_token,ctx=other_back[0],want=(403,));self.check("restart_retired_bearer_denied_other_cert")
        old_login();self.check("restart_retired_native_login_denied")
        self.check("restart_revoked_serial_persisted",crl_serial())
        self.api("GET",c6.META,new_token,ctx=new_back[0],want=(403,));self.check("restart_native_policy_persisted")
        front("restart_broker_gateway_admitted",new_front[0],200,expected=expected)
        front("restart_unrelated_auditor_admitted",auditor[0],200,c6.META,expected={"version":2})
        self.check("restart_checkpoint_exact",self.f.checkpoint()["sha256"]==checkpoint)
        member=next(p for p in self.store.rglob("*") if p.is_file() and not p.is_symlink())
        spec={"files":[str(member),str(self.old_backup/"manifest.json")],
              "dirs":[str(self.store),str(self.old_backup)],"pids":[self.native.pid]}
        self.check("native_storage_and_backup_custody_denied",self.f.run("producer","probe","--request",
                   b.canonical(spec).decode())=={"denied":True})
        # Graceful cold backup after the native token and CRL retirement are
        # observed in the restarted store. The signed public gate remains live.
        self.stop();self.check("final_graceful_stop")
        self.new_pin=snapshot(self.store,self.current_backup,checkpoint,binding,2)
        verify_snapshot(self.current_backup,self.new_pin,checkpoint,binding,2)
        self.check("final_cold_backup_pinned")
        for src in (self.old_backup,self.current_backup):
            for row in inventory(src/"store"):
                if row["kind"]=="file":
                    raw=(src/"store"/row["path"]).read_bytes()
                    require(all(value.encode() not in raw for value in private),"private fixture value in cold backup")
        self.check("private_fixture_values_not_in_cold_backup")
        bad=self.issuer/"rejected-stale"
        expect_reject(lambda:restore(self.old_backup,bad,self.old_pin,checkpoint,binding,2),bad)
        self.check("stale_backup_current_authority_denied")
        tampered=self.issuer/"tampered-backup"
        shutil.copytree(self.current_backup,tampered)
        first=next(row for row in inventory(tampered/"store") if row["kind"]=="file")
        p=tampered/"store"/first["path"]
        p.write_bytes(p.read_bytes()+b"modified")
        bad=self.issuer/"rejected-tamper"
        expect_reject(lambda:restore(tampered,bad,self.new_pin,checkpoint,binding,2),bad)
        self.check("tampered_backup_restore_denied")
        unexpected=self.issuer/"unexpected-backup"
        shutil.copytree(self.current_backup,unexpected)
        (unexpected/"unlisted").write_bytes(b"fixture")
        bad=self.issuer/"rejected-unexpected"
        expect_reject(lambda:restore(unexpected,bad,self.new_pin,checkpoint,binding,2),bad)
        self.check("unexpected_backup_entry_denied")
        # Deliberate fault only: clone the authentic OLD image using its own
        # earlier checkpoint. The active signed gate is NOT rolled back.
        # No production recovery path authorizes this stale image as current.
        self.store.rename(self.issuer/"original-current-store")
        restore(self.old_backup,self.store,self.old_pin,self.old_checkpoint,self.old_binding,1,c7.BAO_UID)
        self.check("stale_backup_test_clone_restored")
        self.start();self.check("stale_restart_initialized_sealed")
        self.unseal_existing();self.check("stale_restart_unsealed")
        self.check("stale_native_old_bearer_reappeared",native_version(old_token,new_back[0],v1,1))
        self.api("GET",c6.DATA,new_token,ctx=new_back[0],want=(403,));self.check("stale_native_replacement_bearer_denied")
        deny("stale_broker_gateway_denied",new_front[0])
        deny_write("stale_broker_custodian_write_denied")
        deny("stale_broker_auditor_denied",auditor[0],c6.META)
        self.check("stale_native_version_unchanged",native_version(old_token,new_back[0],v1,1))
        self.stop();self.check("stale_clone_graceful_stop")
        self.store.rename(self.issuer/"stale-test-store")
        restore(self.current_backup,self.store,self.new_pin,checkpoint,binding,2,c7.BAO_UID)
        self.check("exact_current_backup_fresh_restore")
        self.start();self.check("restored_native_initialized_sealed")
        deny_write("restored_sealed_broker_write_denied")
        self.unseal_existing();self.check("restored_native_unsealed")
        self.check("restored_native_version_exact",native_version(new_token,new_back[0],v2,2))
        self.api("GET",c6.DATA,old_token,ctx=new_back[0],want=(403,));self.check("restored_retired_bearer_denied")
        old_login();self.check("restored_retired_native_login_denied")
        self.check("restored_revoked_serial_persisted",crl_serial())
        self.api("GET",c6.META,new_token,ctx=new_back[0],want=(403,));self.check("restored_native_policy_persisted")
        front("restored_broker_gateway_admitted",new_front[0],200,expected=expected)
        front("restored_broker_stale_cas_denied",custodian[0],400,method="POST",
              payload={"cas":1,"fixture":v1},expected={"error":"upstream denied"})
        front("restored_auditor_admitted",auditor[0],200,c6.META,expected={"version":2})
        self.check("restored_checkpoint_exact",self.f.checkpoint()["sha256"]==checkpoint)
        state=g.strict((self.root/"producer"/"gate"/"state.json").read_bytes())
        identity(proxy.pid,c7.BROKER_UID)
        self.check("native_generation_and_checkpoint_continuity",
                   state["phase"]=="ACTIVE" and state["generation"]==2 and e.digest(state["active"])==binding
                   and self.restarts==4 and self.sigkills==1 and self.graceful==3 and proxy.poll() is None)
        require(native_version(new_token,new_back[0],v2,2),"restored final native version changed")

    def receipt(self,commit,baseline,initial,replacement,trust,checkpoint,archive_pin):
        require(self.rows==list(CASES),"durable qualification incomplete")
        return receipt(commit,baseline,self.rows,initial,replacement,trust,checkpoint,archive_pin,self.old_pin,self.new_pin)

    def close(self):
        if self.native is not None and self.native.poll() is None:
            self.native.kill()
            self.native.wait(timeout=5)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("qualify","verify"))
    p.add_argument("--commit",required=True)
    p.add_argument("--binary",type=Path)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--archive",type=Path,required=True)
    p.add_argument("--report",type=Path)
    p.add_argument("--report-pin")
    args=p.parse_args()
    if args.action=="qualify":
        require(args.binary is not None and not args.output.exists() and not args.archive.exists(),"fresh outputs and binary required")
        r=c7.qualify(args.commit,args.binary,args.output,args.archive,Recovery())
        print(b.canonical({"classification":r["classification"],"case_count":r["case_count"],
                           "baseline_c7_case_count":r["baseline_c7_case_count"]}).decode())
    else:
        r=verify(o.json_strict(o.regular(args.report)),args.commit,args.report_pin,args.archive)
        b.write_new(args.output,b.encoded(r))
        print(b.canonical(r).decode())

if __name__=="__main__":
    main()
