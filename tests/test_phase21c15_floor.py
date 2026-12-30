"""C.15 contract regressions; actual distinct UID/TLS/native work is hosted."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,mock
from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c13_authority as a
from deployment import phase21c14_native_bridge as n
from deployment import phase21c15_floor as f
from quantedge import provider_integration as p
from quantedge.provider_adapter import configuration
from quantedge.intelligence_providers import encode
class BackendDouble:
    def __init__(self,commitment):self.current=commitment;self.writes=0
    def observe(self):return self.current.copy()
    def write(self,expected,req,successor):
        a.require(self.current==expected and b.sha(req["value"].encode())==successor["value_hash"],"test CAS")
        self.current=successor.copy();self.writes+=1

class RemoteDouble:
    def __init__(self,store):self.store=store;self.online=True
    def read(self):
        if not self.online:raise OSError("partition")
        return f.verify_receipt(self.store.c,self.store.m,self.store.f,self.store.signer/"public.pem",self.store.read())
    def publish(self,expected,event):
        if not self.online:raise OSError("partition")
        result=self.store.publish(a.digest(expected),event)
        return f.verify_receipt(self.store.c,self.store.m,self.store.f,self.store.signer/"public.pem",result)

class Contract(TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.root=Path(self.tmp.name)
        pin=lambda s:b.sha(s.encode())
        c={"scope":"LOOPBACK","commit":f.BASELINE,"source_pin":a.digest(a.source_receipt(f.BASELINE)),
          "run":"ab"*16,"c12_report_pin":a.C12_REPORT_PIN,"ca_pin":pin("ca"),"audit_public_pin":pin("audit"),
          "authority":{"ip":"127.0.0.1","port":a.PORT,"cert_pin":pin("authority"),"host_pin":pin("authority-host")},
          "clients":{r:{"ip":ip,"cert_pin":pin(r),"host_pin":pin(("authority" if r=="operator" else r)+"-host")}
                     for r,ip in zip(a.ROLES,("127.0.0.2","127.0.0.3","127.0.0.1"))}}
        self.c=a.config(c)
        self.m=n.binding({"classification":"QE21C14_NATIVE_BINDING_V1","config_pin":a.digest(self.c),
            "source_pin":a.digest(n.source_receipt(f.BASELINE)),"candidate":f.BASELINE,"c13_report_pin":n.C13_REPORT_PIN,
            "binary_sha256":pin("binary"),"release":n.VERSION,"endpoint":{"ip":"127.0.0.1","port":n.PORT},
            "mount":n.MOUNT,"auth_mount":n.AUTH,"native_ca_pin":pin("native-ca"),"native_server_pin":pin("native-server"),
            "native_bridge_pin":pin("native-bridge")},self.c)
        for name in ("state","intent","custody","signer"):(self.root/name).mkdir(mode=0o700)
        o.keypair(self.root/"signer")
        self.f=f.binding({"classification":"QE21C15_INDEPENDENT_FLOOR_BINDING_V1","config_pin":a.digest(self.c),
            "native_binding_pin":a.digest(self.m),"source_pin":a.digest(f.source_receipt(f.BASELINE)),"c14_summary_pin":f.C14_REPORT_PIN,
            "endpoint":{"ip":"127.0.0.1","port":f.PORT},"ca_pin":pin("floor-ca"),"server_pin":pin("floor-server"),
            "client_pin":pin("floor-client"),"signer_pin":b.sha((self.root/"signer/public.pem").read_bytes())},self.c,self.m)
        self.store=f.FloorStore(self.c,self.m,self.f,self.root/"custody",self.root/"signer");self.store.initialize()
        self.remote=RemoteDouble(self.store);self.backend=BackendDouble(n.native_expected(self.c,a.initial(self.c)))
        self.engine=f.Authority(self.c,self.m,self.f,self.root/"state",self.root/"intent",self.backend,self.remote);self.engine.initialize()
        self.req=a.plan(self.c)[3]["request"]
    def tearDown(self):self.tmp.cleanup()
    def execute(self,req=None,role="source"):
        ident=self.c["clients"][role];return self.engine.execute(role,ident["ip"],ident["cert_pin"],req or self.req)
    def intent(self):
        s=self.engine.snapshot();nxt,row=a.advance(self.c,s,"source",a.public_request(self.req));pend=n.intent_for(self.c,self.m,s,nxt,row)
        return s,nxt,pend
    def test_no_local_floor_and_exact_remote_commit(self):
        self.execute();self.assertFalse(self.engine.floor.exists());self.assertEqual(self.store.current(),self.engine.snapshot())
    def test_remote_cas_denies_stale_and_nonexact(self):
        s,nxt,pend=self.intent()
        with self.assertRaises(ValueError):self.store.publish(b.sha(b"bad"),pend["event"])
        with self.assertRaises(ValueError):self.store.publish(a.digest(self.remote.read()),dict(pend["event"],epoch=3))
        self.assertEqual(self.store.current(),s)
    def test_remote_outage_before_native_write(self):
        self.remote.online=False
        with self.assertRaises(OSError):self.execute()
        self.assertEqual(self.backend.writes,0);self.assertFalse(self.engine.has_pending())
    def test_combined_state_and_native_rollback_denied(self):
        old=self.engine.snapshot();self.execute()
        a.atomic(self.engine.state,old);self.backend.current=n.native_expected(self.c,old)
        with self.assertRaisesRegex(ValueError,"remote floor mismatch"):self.engine.snapshot()
    def test_remote_commit_ack_lost_reconciles_without_duplicate(self):
        s,nxt,pend=self.intent();a.atomic(self.engine.pending,pend,True);self.backend.current=pend["after"]["native_commitment"]
        a.atomic(self.engine.state,nxt);self.store.publish(a.digest(self.remote.read()),pend["event"])
        r=self.engine.reconcile(a.digest(pend),a.digest(self.remote.read()))
        self.assertEqual(r["decision"],"FORWARD_RECONCILED");self.assertEqual(self.engine.snapshot(),nxt);self.assertEqual(self.backend.writes,0)
    def test_floor_unavailable_after_native_commit(self):
        old=self.engine.snapshot()
        with mock.patch.object(self.remote,"publish",side_effect=OSError("partition")):
            with self.assertRaises(OSError):self.execute()
        self.assertTrue(self.engine.has_pending());self.assertEqual(self.store.current(),old)
        pending=a.read(self.engine.pending);r=self.engine.reconcile(a.digest(pending),a.digest(self.remote.read()))
        self.assertEqual(r["decision"],"FORWARD_RECONCILED");self.assertEqual(self.backend.writes,1)
    def test_floor_reinitialization_denied(self):
        with self.assertRaises(ValueError):self.store.initialize()
    def test_binding_rejects_reuse_and_remote_endpoint(self):
        for change in ({"client_pin":self.m["native_bridge_pin"]},{"endpoint":{"ip":"10.1.1.1","port":f.PORT}}):
            with self.assertRaises(ValueError):f.binding(dict(self.f,**change),self.c,self.m)
    def test_floor_signature_tampering(self):
        row=self.store.read();row["floor"]["sequence"]=5
        with self.assertRaises(ValueError):f.verify_receipt(self.c,self.m,self.f,self.root/"signer/public.pem",row)
    def test_managed_legacy_bypass_denied_before_budget_mutation(self):
        path=self.root/"managed.db";scope={"classification":"C15_MANAGED_OFFLINE_PROVIDER_ONLY","run":self.c["run"],
          "config_pin":a.digest(self.c),"floor_binding_pin":a.digest(self.f),"role":"source"}
        policy=p.create(path,managed=scope);cfg=configuration();before=p.snapshot(path,policy["sha256"])
        with self.assertRaises(PermissionError):p.invoke(path,policy["sha256"],encode(cfg),cfg["sha256"],0)
        self.assertEqual(before,p.snapshot(path,policy["sha256"]))
    def test_marker_stable_and_nonce_role_scoped(self):
        scope={"classification":"C15_MANAGED_OFFLINE_PROVIDER_ONLY","run":self.c["run"],
          "config_pin":a.digest(self.c),"floor_binding_pin":a.digest(self.f),"role":"source"}
        p1=p.managed_request(scope,p.policy(managed=True)["sha256"],0,1,1)
        p2=p.managed_request(dict(scope,role="destination"),p.policy(managed=True)["sha256"],0,3,2)
        self.assertNotEqual(p1["nonce"],p2["nonce"]);self.assertEqual(p1["value"],p2["value"])
        self.assertEqual(p1["nonce"],p.managed_request(scope,p.policy(managed=True)["sha256"],0,1,2)["nonce"])
    def test_denied_source_nonce_cannot_poison_destination(self):
        def do(role,nonce,epoch,version,action,value=None):
            return self.execute({"nonce":nonce,"epoch":epoch,"version":version,"action":action,"value":value},role)
        do("operator","a"*32,1,1,"drain");do("operator","b"*32,2,1,"activate")
        scope={"classification":"C15_MANAGED_OFFLINE_PROVIDER_ONLY","run":self.c["run"],
               "config_pin":a.digest(self.c),"floor_binding_pin":a.digest(self.f),"role":"source"}
        before=p.managed_request(scope,p.policy(managed=True)["sha256"],1,3,1)
        after=p.managed_request(dict(scope,role="destination"),p.policy(managed=True)["sha256"],1,3,1)
        self.assertEqual(self.execute(before,"source")["result"],"DENIED")
        self.assertEqual(self.execute(after,"destination")["result"],"COMMITTED")
        with self.assertRaisesRegex(ValueError,"managed task already committed"):self.execute(after,"destination")
        self.assertEqual(self.backend.writes,1)
        # The floor independently refuses a fabricated successor reusing the marker.
        s=self.store.current();res,new=a.advance(self.c,s,"destination",a.public_request(dict(after,nonce=f.MANAGED_PREFIX+"f"*28,version=2)))
        with self.assertRaises(ValueError):self.store.publish(a.digest(self.remote.read()),new)
        self.assertEqual(self.store.current(),s)
