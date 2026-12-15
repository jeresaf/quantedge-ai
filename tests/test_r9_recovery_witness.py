import hashlib
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from deployment.r9_recovery_witness import (PLAN_CLASS, REVISION, CLASSIFICATION, sha,
    validate_plan, statement, verify_bundle, public_der, record_once)

def raw(x):
    return json.dumps(x,sort_keys=True).encode()
H="a"*64
TOOLS={"age":H,"age-keygen":H}

def fixture():
    p={"classification":PLAN_CLASS,"schema":1,"source_commit":REVISION,"challenge":"c"*64,
       "age_recipient":"age1"+"q"*58,"roles":{
       "source":{"operator_id":"source","host_id":"host-a","signing_key_sha256":"1"*64,"tool_sha256":TOOLS},
       "destination":{"operator_id":"destination","host_id":"host-b","signing_key_sha256":"2"*64,"tool_sha256":TOOLS}}}
    summaries={"research":{"reserved":7,"started":7,"state_sha256":H,"completed":{"job":H}},
               "archive":{"pins":4,"datasets":4,"catalog_sha256":H}}
    receipt={"classification":CLASSIFICATION,"schema":1,"source_commit":REVISION,"production_admission":False,
             "real_orders":0,"files":{n:sha(n.encode()) for n in ("research.age","archive.age","policy.json")},
             "export_tool_sha256":TOOLS,"commitments":{k:{"manifest_sha256":H,"summary":v} for k,v in summaries.items()}}
    recovery={"classification":CLASSIFICATION,"status":"PASS","source_commit":REVISION,
              "receipt_sha256":sha(raw(receipt)),"summaries":summaries,"offline_execution":"BLOCKED",
              "physical_independence":"UNVERIFIED","production_admission":False,"release_authorized":False,
              "real_orders":0,"recover_tool_sha256":TOOLS}
    return p,receipt,recovery

class RecoveryWitnessTests(unittest.TestCase):
    def test_role_separation_and_pin(self):
        p,_,_=fixture()
        with self.assertRaisesRegex(ValueError,"digest mismatch"):
            validate_plan(raw(p),"0"*64)
        for field in ("operator_id","host_id","signing_key_sha256"):
            p,_,_=fixture()
            p["roles"]["destination"][field]=p["roles"]["source"][field]
            with self.assertRaisesRegex(ValueError,"role separation"):
                validate_plan(raw(p),sha(raw(p)))

    def test_source_cannot_use_destination_report(self):
        p,r,d=fixture()
        with self.assertRaisesRegex(ValueError,"wrong statement role"):
            statement(raw(p),sha(raw(p)),raw(r),"source",raw(d))

    def test_wrong_receipt_or_offline_status(self):
        for field,value in (("receipt_sha256","0"*64),("offline_execution","OPEN")):
            p,r,d=fixture()
            d[field]=value
            with self.assertRaisesRegex(ValueError,"recovery report"):
                statement(raw(p),sha(raw(p)),raw(r),"destination",raw(d))

    def test_local_replay(self):
        with TemporaryDirectory() as tmp:
            result={"challenge":"a"*64}
            record_once(tmp,result)
            with self.assertRaises(FileExistsError):
                record_once(tmp,result)

    @unittest.skipUnless(shutil.which("openssl"),"OpenSSL required")
    def test_two_signatures_and_tampering(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            p,r,d=fixture()
            for role in ("source","destination"):
                priv=root/(role+".key")
                pub=root/(role+".pub.pem")
                subprocess.run(["openssl","genpkey","-algorithm","ED25519","-out",str(priv)],check=True,capture_output=True)
                subprocess.run(["openssl","pkey","-in",str(priv),"-pubout","-out",str(pub)],check=True,capture_output=True)
                p["roles"][role]["signing_key_sha256"]=sha(public_der(pub.read_bytes()))
            for n,obj in (("plan.json",p),("receipt.json",r),("recovery.json",d)):
                (root/n).write_bytes(raw(obj))
            for n in r["files"]:
                (root/n).write_bytes(n.encode())
            pin=sha(raw(p))
            for role in ("source","destination"):
                msg=root/(role+".json")
                msg.write_bytes(raw(statement(raw(p),pin,raw(r),role,raw(d) if role=="destination" else None)))
                subprocess.run(["openssl","pkeyutl","-sign","-rawin","-inkey",str(root/(role+".key")),
                    "-in",str(msg),"-out",str(root/(role+".sig"))],check=True,capture_output=True)
            result=verify_bundle(root,pin)
            self.assertEqual(result["verified_role_signatures"],2)
            self.assertEqual(result["physical_independence"],"UNVERIFIED")
            self.assertFalse(result["release_authorized"])
            sig=root/"destination.sig"
            saved=sig.read_bytes()
            sig.write_bytes(bytes([saved[0]^1])+saved[1:])
            with self.assertRaisesRegex(ValueError,"signature invalid"):
                verify_bundle(root,pin)
            sig.write_bytes(saved)
            (root/"archive.age").write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError,"transfer digest"):
                verify_bundle(root,pin)
