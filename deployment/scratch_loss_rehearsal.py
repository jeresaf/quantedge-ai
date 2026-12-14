"""Encrypted recovery after simulated loss of newly created disposable state."""
import json
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from deployment.custody_fixture import classic_key
from deployment.signed_smoke import prepare
from quantedge.encrypted_backup import encrypt,restore
from quantedge.research_backup import backup
from quantedge.research_queue import Queue
from quantedge.research_service import load_policy
from quantedge.research_scheduler import run
from quantedge.scheduler_evidence import reconcile,payload
from quantedge.experiment_registry import digest

def rehearse():
    with TemporaryDirectory(prefix="scratch-loss-fixture-") as tmp:
        p=Path(tmp)
        source=p/"source"
        source.mkdir(mode=0o700)
        prepare(source,p/"policy.json")
        policy=load_policy(p/"policy.json")
        q=Queue(source,policy)
        if run(q,cycles=1)["outcomes"]!={"COMPLETE":1}:
            raise ValueError("fixture failed")
        before=reconcile(q)
        if len(before["jobs"])!=1 or before["reserved"]!=7 or before["started"]!=7:
            raise ValueError("fixture budget mismatch")
        jid=before["jobs"][0]["job_id"]
        original=digest(payload(q,jid))
        key=p/"identity.txt"
        recipient=classic_key(key)
        wrong=p/"wrong.txt"
        classic_key(wrong)
        snapshot=p/"snapshot"
        expected=backup(q,snapshot)
        encrypted=p/"snapshot.age"
        encrypt(snapshot,encrypted,recipient=recipient,expected_sha256=expected)
        # These paths are allocated exclusively inside this function's temporary directory.
        del q
        shutil.rmtree(source)
        shutil.rmtree(snapshot)
        if source.exists() or snapshot.exists():
            raise ValueError("loss simulation failed")
        damaged=p/"damaged.age"
        raw=bytearray(encrypted.read_bytes())
        raw[-1]^=1
        damaged.write_bytes(raw)
        negative=[]
        for name,cipher,identity,manifest,error in (
            ("wrong_identity",encrypted,wrong,expected,subprocess.CalledProcessError),
            ("wrong_manifest",encrypted,key,"0"*64,ValueError),
            ("damaged_ciphertext",damaged,key,expected,subprocess.CalledProcessError)):
            dest=p/name
            try:
                restore(cipher,dest,identity=identity,expected_sha256=manifest,policy=policy)
            except error:
                if dest.exists():
                    raise ValueError("failed restore published state")
                negative.append(name)
            else:
                raise ValueError("unsafe restore accepted: "+name)
        restore(encrypted,p/"restored",identity=key,expected_sha256=expected,policy=policy)
        recovered=Queue(p/"restored",policy)
        if reconcile(recovered)!=before or digest(payload(recovered,jid))!=original:
            raise ValueError("restored evidence changed")
        try:
            run(recovered)
        except PermissionError:
            pass
        else:
            raise ValueError("offline snapshot execution permitted")
        if reconcile(recovered)!=before:
            raise ValueError("blocked execution modified recovered state")
        return {"classification":"DISPOSABLE_ENCRYPTED_LOSS_REHEARSAL","status":"PASS",
                "source_deleted":True,"plaintext_snapshot_deleted":True,
                "manifest_sha256":expected,"evidence_sha256":original,
                "reserved":before["reserved"],"started":before["started"],
                "negative_checks":negative,"snapshot_execution":"BLOCKED",
                "production_admission":False,"real_orders":0}

if __name__=="__main__":
    print(json.dumps(rehearse(),sort_keys=True))
