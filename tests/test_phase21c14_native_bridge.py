"""C.14 strict transaction, native commitment and recovery regressions.

Native network/storage execution is independently covered by the hosted
OpenBao qualification; these tests use an explicitly in-memory test double.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,mock
import copy
from deployment import phase21b_boundary as b
from deployment import phase21c13_authority as a
from deployment import phase21c14_native_bridge as n

class BackendDouble:
    def __init__(self,commitment):self.current=commitment;self.writes=0
    def observe(self):return copy.deepcopy(self.current)
    def write(self,expected,req,successor):
        a.require(self.current==expected and b.sha(req["value"].encode())==successor["value_hash"],"test CAS")
        self.current=copy.deepcopy(successor);self.writes+=1

class Contract(TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.root=Path(self.tmp.name)
        def pin(s):return b.sha(s.encode())
        c={"scope":"LOOPBACK","commit":n.BASELINE,"source_pin":a.digest(a.source_receipt(n.BASELINE)),
          "run":"ab"*16,"c12_report_pin":a.C12_REPORT_PIN,"ca_pin":pin("ca"),"audit_public_pin":pin("audit"),
          "authority":{"ip":"127.0.0.1","port":a.PORT,"cert_pin":pin("authority"),"host_pin":pin("authority-host")},
          "clients":{r:{"ip":ip,"cert_pin":pin(r),"host_pin":pin(("authority" if r=="operator" else r)+"-host")}
                     for r,ip in zip(a.ROLES,("127.0.0.2","127.0.0.3","127.0.0.1"))}}
        self.c=a.config(c)
        self.m=n.binding({"classification":"QE21C14_NATIVE_BINDING_V1","config_pin":a.digest(self.c),
            "source_pin":a.digest(n.source_receipt(n.BASELINE)),"candidate":n.BASELINE,"c13_report_pin":n.C13_REPORT_PIN,
            "binary_sha256":pin("binary"),"release":n.VERSION,"endpoint":{"ip":"127.0.0.1","port":n.PORT},
            "mount":n.MOUNT,"auth_mount":n.AUTH,"native_ca_pin":pin("native-ca"),"native_server_pin":pin("native-server"),
            "native_bridge_pin":pin("native-bridge")},self.c)
        for p in ("state","floor"):(self.root/p).mkdir(mode=0o700)
        self.backend=BackendDouble(n.native_expected(self.c,a.initial(self.c)))
        self.engine=n.NativeAuthority(self.c,self.m,self.root/"state",self.root/"floor",self.backend);self.engine.initialize()
        self.req=a.plan(self.c)[3]["request"]
    def tearDown(self):self.tmp.cleanup()
    def execute(self,req=None,role="source"):
        ident=self.c["clients"][role];return self.engine.execute(role,ident["ip"],ident["cert_pin"],req or self.req)
    def plan(self):
        s=self.engine.snapshot();ns,event=a.advance(self.c,s,"source",a.public_request(self.req));p=n.intent_for(self.c,self.m,s,ns,event)
        return s,ns,p
    def test_native_actual_double_replay_cannot_write_twice(self):
        self.assertEqual(self.execute()["result"],"COMMITTED")
        self.assertEqual(self.execute()["result"],"REPLAY");self.assertEqual(self.backend.writes,1)
        self.assertEqual(self.engine.snapshot()["version"],2)
    def test_deny_before_operation_on_stale_native(self):
        self.execute();self.backend.current=n.native_expected(self.c,a.initial(self.c))
        with self.assertRaisesRegex(ValueError,"native commitment mismatch"):self.engine.snapshot()
        with self.assertRaises(ValueError):self.execute()
        self.assertEqual(self.backend.writes,1)
    def test_same_version_wrong_native_marker_denied(self):
        self.backend.current["transaction"]=b.sha(b"alternate")
        with self.assertRaises(ValueError):self.engine.snapshot()
    def test_native_binding_rejects_remote_or_front_identity(self):
        for bad in ({"endpoint":{"ip":"192.168.0.1","port":n.PORT}},{"native_ca_pin":self.c["ca_pin"]},{"c13_report_pin":b.sha(b"wrong")},{"mount":"other"}):
            with self.assertRaises(ValueError):n.binding(dict(self.m,**bad),self.c)
    def test_abort_before_native_commit(self):
        s,ns,p=self.plan();a.atomic(self.engine.pending,p,True)
        result=self.engine.reconcile(a.digest(p),a.digest(p["before"]))
        self.assertEqual(result["decision"],"ABORTED_UNCOMMITTED")
        self.assertEqual(self.engine.snapshot(),s);self.assertEqual(self.backend.writes,0)
    def test_forward_after_native_before_local_state(self):
        s,ns,p=self.plan();a.atomic(self.engine.pending,p,True);self.backend.current=p["after"]["native_commitment"]
        with self.assertRaises(ValueError):self.engine.snapshot()
        res=self.engine.reconcile(a.digest(p),a.digest(p["before"]));self.assertEqual(res["decision"],"FORWARD_RECONCILED")
        self.assertEqual(self.engine.snapshot(),ns);self.assertEqual(self.backend.writes,0)
    def test_forward_after_state_before_floor(self):
        s,ns,p=self.plan();a.atomic(self.engine.pending,p,True);self.backend.current=p["after"]["native_commitment"];a.atomic(self.engine.state,ns)
        res=self.engine.reconcile(a.digest(p),a.digest(p["before"]));self.assertEqual(res["decision"],"FORWARD_RECONCILED")
        self.assertEqual(self.engine.snapshot(),ns)
    def test_forward_after_floor_before_clear(self):
        s,ns,p=self.plan();a.atomic(self.engine.pending,p,True);self.backend.current=p["after"]["native_commitment"]
        a.atomic(self.engine.state,ns);a.atomic(self.engine.floor,p["after"])
        self.assertEqual(self.engine.reconcile(a.digest(p),a.digest(p["after"]))["decision"],"FORWARD_RECONCILED")
        self.assertEqual(self.engine.snapshot(),ns)
    def test_wrong_pending_or_floor_pin_does_not_mutate(self):
        _,_,p=self.plan();a.atomic(self.engine.pending,p,True)
        for pp,fp in ((b.sha(b"bad"),a.digest(p["before"])),(a.digest(p),b.sha(b"bad"))):
            with self.assertRaises(ValueError):self.engine.reconcile(pp,fp)
        self.assertTrue(self.engine.has_pending());self.assertEqual(self.backend.writes,0)
    def test_unknown_fork_and_impossible_order_denied(self):
        s,ns,p=self.plan()
        with self.assertRaises(ValueError):n.reconcile_decision(self.c,self.m,s,p["before"],p,dict(p["after"]["native_commitment"],transaction=b.sha(b"other")))
        with self.assertRaises(ValueError):n.reconcile_decision(self.c,self.m,s,p["after"],p,p["after"]["native_commitment"])
        with self.assertRaises(ValueError):n.reconcile_decision(self.c,self.m,ns,p["before"],p,p["before"]["native_commitment"])
    def test_tampered_pending_resealed_denied(self):
        s,ns,p=self.plan();p["event"]["role"]="destination";p["sha256"]=b.sha(b.canonical({k:v for k,v in p.items() if k!="sha256"}))
        with self.assertRaises(ValueError):n.intent_states(self.c,self.m,s,p)
    def test_native_write_failure_leaves_pending_and_blocks(self):
        with mock.patch.object(self.backend,"write",side_effect=OSError("test disconnect")):
            with self.assertRaises(OSError):self.execute()
        self.assertTrue(self.engine.has_pending())
        with self.assertRaises(ValueError):self.engine.snapshot()
    def test_no_native_mutation_for_denials_or_read(self):
        self.assertEqual(self.execute(a.plan(self.c)[0]["request"])["result"],"READ")
        self.assertEqual(self.execute(a.plan(self.c)[1]["request"],"destination")["result"],"DENIED")
        self.assertEqual(self.backend.writes,0)
    def test_native_shape_rejects_tombstone_and_wrong_run(self):
        v={"data":{"data":{"fixture":a.GENESIS_VALUE,"run":self.c["run"],"transaction":a.ZERO},
                   "metadata":{"version":1,"destroyed":False,"deletion_time":""}}}
        self.assertEqual(n.observation(v,self.c["run"]),self.backend.current)
        for mod in ({"version":True},{"destroyed":True},{"deletion_time":"yesterday"}):
            vv=copy.deepcopy(v);vv["data"]["metadata"].update(mod)
            with self.assertRaises(ValueError):n.observation(vv,self.c["run"])
        with self.assertRaises(ValueError):n.observation(v,"ff"*16)
    def test_report_scope_does_not_promote(self):
        s=self.engine.snapshot();body=n.report_body(self.c,self.m,s)
        self.assertTrue(body["actual_native_backend"])
        self.assertFalse(body["production_application_integrated"])
        self.assertFalse(body["production_admission"])
