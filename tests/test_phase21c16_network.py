"""Cross-host binding and fail-closed contracts; actual netns qualification is hosted."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c13_authority as a
from deployment import phase21c14_native_bridge as n
from deployment import phase21c15_floor as f15
from deployment import phase21c16_network as x
from test_phase21c15_floor import BackendDouble, RemoteDouble


class NetworkContract(TestCase):
    def setUp(self):
        self.temp=TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        pin=lambda v:b.sha(v.encode())
        for name in ("state","intent","custody","signer"):(self.root/name).mkdir(mode=0o700)
        o.keypair(self.root/"signer")
        nodes={r:{"ip":x.IPS[r],"host_pin":pin(r+"-host")} for r in x.NODES}
        self.c=a.config({"scope":"OWNER_VM","commit":x.BASELINE,"source_pin":a.digest(a.source_receipt(x.BASELINE)),
                         "run":"a1"*16,"c12_report_pin":a.C12_REPORT_PIN,"ca_pin":pin("front-ca"),"audit_public_pin":pin("audit"),
                         "authority":{**nodes["authority"],"port":a.PORT,"cert_pin":pin("authority-cert")},
                         "clients":{r:{**nodes[x.node(r)],"cert_pin":pin(r+"-cert")} for r in a.ROLES}})
        self.p=a.digest(x.source_receipt(x.BASELINE))
        self.m={"classification":"QE21C16_NATIVE_NETWORK_BINDING_V1","config_pin":a.digest(self.c),"source_pin":self.p,
                "candidate":x.BASELINE,"c13_report_pin":n.C13_REPORT_PIN,"binary_sha256":pin("binary"),"release":n.VERSION,
                "endpoint":{"ip":x.IPS["native"],"port":n.PORT},"mount":n.MOUNT,"auth_mount":n.AUTH,
                "native_ca_pin":pin("native-ca"),"native_server_pin":pin("native-cert"),"native_bridge_pin":pin("bridge-cert")}
        self.f={"classification":"QE21C16_REMOTE_FLOOR_BINDING_V1","config_pin":a.digest(self.c),"native_binding_pin":a.digest(self.m),
                "source_pin":self.p,"c14_summary_pin":f15.C14_REPORT_PIN,"endpoint":{"ip":x.IPS["floor"],"port":f15.PORT},
                "ca_pin":pin("floor-ca"),"server_pin":pin("floor-cert"),"client_pin":pin("floor-client"),
                "signer_pin":b.sha((self.root/"signer/public.pem").read_bytes())}
        self.t={"classification":"QE21C16_PRIVATE_NETWORK_BINDING_V1","scope":x.HOSTED,"candidate":x.BASELINE,"source_pin":self.p,
                "c15_summary_pin":x.C15_SUMMARY_PIN,"config_pin":a.digest(self.c),"nodes":nodes,
                "native_binding_pin":a.digest(self.m),"floor_binding_pin":a.digest(self.f)}
        self.store=x.FloorStore(self.c,self.m,self.f,self.t,self.root/"custody",self.root/"signer");self.store.initialize()
        self.remote=RemoteDouble(self.store);self.backend=BackendDouble(n.native_expected(self.c,a.initial(self.c)))
        self.engine=x.Authority(self.c,self.m,self.f,self.t,self.root/"state",self.root/"intent",self.backend,self.remote)
        self.engine.initialize()
        self.req={"nonce":"ab"*16,"action":"write","epoch":1,"version":1,"value":"fabricated-"+"12"*16}
    def test_scope_bound_and_both_modes_distinct(self):
        self.assertEqual(x.bindings(self.c,self.m,self.f,self.t),self.t)
        owner=dict(self.t,scope=x.OWNER)
        self.assertNotEqual(a.digest(owner),a.digest(self.t))
        with self.assertRaises(ValueError):n.binding(self.m,self.c)
        with self.assertRaises(ValueError):f15.binding(self.f,self.c,self.m)
    def test_shared_host_rejected(self):
        t=deepcopy(self.t);t["nodes"]["floor"]["host_pin"]=t["nodes"]["native"]["host_pin"]
        with self.assertRaises(ValueError):x.bindings(self.c,self.m,self.f,t)
    def test_wrong_node_rejected(self):
        with mock.patch.object(x,"identity_pin",return_value=self.t["nodes"]["floor"]["host_pin"]):
            with self.assertRaisesRegex(ValueError,"wrong execution node"):x.preflight(self.c,self.t,"source")
    def test_external_endpoint_rejected_even_with_recomputed_pins(self):
        m=deepcopy(self.m);m["endpoint"]["ip"]="192.168.2.1"
        f=dict(self.f,native_binding_pin=a.digest(m));t=dict(self.t,native_binding_pin=a.digest(m),floor_binding_pin=a.digest(f))
        with self.assertRaises(ValueError):x.bindings(self.c,m,f,t)
    def test_native_floor_trust_reuse_rejected(self):
        f=dict(self.f,client_pin=self.m["native_bridge_pin"]);t=dict(self.t,floor_binding_pin=a.digest(f))
        with self.assertRaises(ValueError):x.bindings(self.c,self.m,f,t)
    def test_baseline_receipt_required(self):
        with self.assertRaises(ValueError):x.bindings(self.c,self.m,self.f,dict(self.t,c15_summary_pin=b.sha(b"changed")))
    def test_explicit_remote_cas_and_no_local_floor(self):
        peer=self.c["clients"]["source"];self.engine.execute("source",peer["ip"],peer["cert_pin"],self.req)
        self.assertEqual(self.engine.snapshot(),self.store.current());self.assertFalse(self.engine.floor.exists())
    def test_partition_before_native_write(self):
        self.remote.online=False;peer=self.c["clients"]["source"]
        with self.assertRaises(OSError):self.engine.execute("source",peer["ip"],peer["cert_pin"],self.req)
        self.assertEqual(self.backend.writes,0);self.assertFalse(self.engine.has_pending())
    def test_forward_recover_only_with_exact_pins(self):
        peer=self.c["clients"]["source"]
        with mock.patch.object(self.remote,"publish",side_effect=OSError("partition")):
            with self.assertRaises(OSError):self.engine.execute("source",peer["ip"],peer["cert_pin"],self.req)
        pending=a.read(self.engine.pending);floor=self.remote.read()
        with self.assertRaises(ValueError):self.engine.reconcile(b.sha(b"wrong"),a.digest(floor))
        result=self.engine.reconcile(a.digest(pending),a.digest(floor))
        self.assertEqual(result["decision"],"FORWARD_RECONCILED");self.assertEqual(self.backend.writes,1)
    def test_owner_fault_injection_refused(self):
        self.engine.t=dict(self.t,scope=x.OWNER);self.engine.fault="after_native"
        with self.assertRaises(ValueError):self.engine.inject("after_native")
    def test_bridge_denies_arbitrary_route_without_transport(self):
        obj=object.__new__(x.Native)
        with mock.patch.object(x,"transport") as call:
            with self.assertRaises(ValueError):obj.call("GET","/sys/auth")
            call.assert_not_called()
    def test_firewall_default_deny_and_exact_flows(self):
        source=x.firewall_rules("source");floor=x.firewall_rules("floor")
        self.assertIn(":INPUT DROP",source);self.assertIn(":OUTPUT DROP",source)
        self.assertIn(f"-d {x.IPS['authority']} -p tcp --dport {a.PORT}",source)
        self.assertNotIn(x.IPS["native"],source);self.assertNotIn(x.IPS["floor"],source)
        self.assertIn(f"-s {x.IPS['authority']} -d {x.IPS['floor']} -p tcp --dport {f15.PORT}",floor)
        self.assertNotIn(x.IPS["source"],floor)
