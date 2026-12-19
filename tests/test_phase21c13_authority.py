"""Exact fencing authority contract and replay/floor regressions."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,mock
import os
from deployment import phase21b_boundary as b
from deployment import phase21c13_authority as a

class Contract(TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.root=Path(self.tmp.name)
        def pin(s):return b.sha(s.encode())
        self.c=a.config({"scope":"LOOPBACK","commit":a.BASELINE,"source_pin":a.digest(a.source_receipt(a.BASELINE)),
          "run":"ab"*16,"c12_report_pin":a.C12_REPORT_PIN,"ca_pin":pin("ca"),"audit_public_pin":pin("audit"),
          "authority":{"ip":"127.0.0.1","port":a.PORT,"cert_pin":pin("authority"),"host_pin":pin("authority-host")},
          "clients":{r:{"ip":ip,"cert_pin":pin(r),"host_pin":pin(("authority" if r=="operator" else r)+"-host")}
                     for r,ip in zip(a.ROLES,("127.0.0.2","127.0.0.3","127.0.0.1"))}})
        for name in ("state","floor"):(self.root/name).mkdir(mode=0o700)
        self.engine=a.Authority(self.c,self.root/"state",self.root/"floor");self.engine.initialize()
    def tearDown(self):self.tmp.cleanup()
    def step(self,w):
        ident=self.c["clients"][w["role"]]
        return self.engine.execute(w["role"],ident["ip"],ident["cert_pin"],w["request"])
    def test_exact_plan_and_replay(self):
        steps=a.plan(self.c)
        for w in steps:self.assertEqual(self.step(w)["result"],w["expected"])
        self.assertEqual(a.verify_plan({"config":self.c,"state":self.engine.snapshot()}),19)
        self.assertEqual(self.engine.snapshot()["version"],3)
    def test_config_rejects_duplicate_host_or_leaf(self):
        for key in ("host_pin","cert_pin","ip"):
            clients={r:dict(v) for r,v in self.c["clients"].items()};clients["destination"][key]=clients["source"][key]
            with self.assertRaises(ValueError):a.config(dict(self.c,clients=clients))
    def test_owner_requires_private_addresses(self):
        with self.assertRaises(ValueError):a.config(dict(self.c,scope="OWNER_VM"))
    def test_owner_attestation_required_before_host_checks(self):
        with self.assertRaises(ValueError):a.owner_preflight(dict(self.c,scope="OWNER_VM"),"source",None)
    def test_external_config_pin(self):
        p=self.root/"config";a.atomic(p,self.c,True)
        self.assertEqual(a.load_config(p,a.digest(self.c)),self.c)
        with self.assertRaises(ValueError):a.load_config(p,b.sha(b"wrong"))
    def test_malformed_and_nonfabricated_payload(self):
        w=a.plan(self.c)[3]["request"]
        for bad in (dict(w,value="real-secret"),dict(w,epoch=True),dict(w,version=0),dict(w,extra=False),dict(w,action="write-any")):
            with self.assertRaises(ValueError):a.request_shape(bad)
        with self.assertRaises(ValueError):a.strict(b'{"x":1,"x":2}\n')
    def test_identity_no_commit(self):
        w=a.plan(self.c)[0];i=self.c["clients"]["source"]
        for addr,pin in ((self.c["clients"]["destination"]["ip"],i["cert_pin"]),(i["ip"],b.sha(b"wrong"))):
            with self.assertRaises(ValueError):self.engine.execute("source",addr,pin,w["request"])
        self.assertEqual(self.engine.snapshot()["events"],[])
    def test_state_tamper_and_floor_mismatch(self):
        s=self.engine.snapshot();self.step(a.plan(self.c)[0])
        a.atomic(self.engine.state,s)
        with self.assertRaises(ValueError):self.engine.snapshot()
        with self.assertRaises(ValueError):self.engine.initialize()
    def test_interrupted_floor_write(self):
        original=a.atomic
        def fail(path,obj,new=False):
            if path==self.engine.floor:raise OSError("injected")
            return original(path,obj,new)
        with mock.patch.object(a,"atomic",side_effect=fail):
            with self.assertRaises(OSError):self.step(a.plan(self.c)[0])
        with self.assertRaises(ValueError):self.engine.snapshot()
    def test_floor_symlink_and_nonprivate_denied(self):
        self.engine.floor.chmod(0o644)
        with self.assertRaises(ValueError):self.engine.snapshot()
        self.engine.floor.unlink();self.engine.floor.symlink_to(self.engine.state)
        with self.assertRaises(OSError):self.engine.snapshot()
    def test_state_replay_rejects_resealed_mutation(self):
        self.step(a.plan(self.c)[0]);s=self.engine.snapshot();row=s["events"][0]
        row["result"]="COMMITTED";row["sha256"]=b.sha(b.canonical({k:v for k,v in row.items() if k!="sha256"}))
        with self.assertRaises(ValueError):a.validate_state(self.c,s)
    def test_journal_bounded(self):
        s=a.initial(self.c)
        for i in range(a.MAX_EVENTS):
            r={"nonce":f"{i:032x}","action":"read","epoch":1,"version":1,"value_hash":None}
            s,_=a.advance(self.c,s,"source",r)
        with self.assertRaises(ValueError):a.advance(self.c,s,"source",r)
    def test_no_nested_floor(self):
        nested=self.engine.state_dir/"nested";nested.mkdir(mode=0o700)
        with self.assertRaises(ValueError):a.Authority(self.c,self.engine.state_dir,nested)
