"""Focused native retirement journal and fail-closed contract tests."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock
from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c12_native_fence as c

class NativeFenceContract(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=TemporaryDirectory();cls.root=Path(cls.tmp.name)
        o.keypair(cls.root);cls.pub=cls.root/"public.pem"
        def pin(label):return b.sha(label.encode())
        cls.a=c.validate_anchor({"classification":"QE21C12_NATIVE_RETIREMENT_ANCHOR_V1",
            "cutover_epoch_pin":pin("epoch"),"migration_stage_pin":pin("migration"),
            "checkpoint_pin":pin("checkpoint"),"binding_sha256":pin("binding"),
            "authority_pin":b.sha(cls.pub.read_bytes()),"source_mount":c.SOURCE,"destination_mount":c.TARGET,
            "destination_uid":c.DEST_UID,"destination_backend_pins":{r:pin("backend-"+r) for r in c.ROLES},
            "destination_front_server_pin":pin("front-server"),"front_role_pins":{r:pin("front-"+r) for r in c.ROLES},
            "front_crl_pin":pin("crl")})
        cls.rows=[]
        prev=o.ZERO
        for seq,observed in enumerate(([True,False],[False,False],[False,True]),1):
            cls.rows=c.decide(cls.a,cls.pub,cls.sign,cls.rows,seq,prev,observed)
            prev=cls.rows[-1]["sha256"]
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    @classmethod
    def sign(cls,body):return o.signed(cls.root,body)
    def test_inventory_exact(self):
        self.assertEqual(len(c.CASES),42)
        self.assertEqual(len(set(c.CASES)),42)
        self.assertEqual(c.chain_check(self.a,self.pub,self.rows),self.rows[-1])
    def test_anchor_scope(self):
        for fields in ({"source_mount":c.TARGET},{"destination_uid":False},
                       {"front_crl_pin":o.ZERO},{"authority_pin":self.a["checkpoint_pin"]},
                       {"destination_backend_pins":{"gateway":b.sha(b"key")}}):
            with self.assertRaises(ValueError):c.validate_anchor(dict(self.a,**fields))
    def test_observation_mismatch(self):
        one,two,three=self.rows
        for sequence,prev,rows,observed in ((2,one["sha256"],[one],[True,False]),
            (3,two["sha256"],[one,two],[False,False]),(3,two["sha256"],[one,two],[True,True]),
            (3,two["sha256"],[one,two],[0,1])):
            with self.assertRaises(ValueError):c.decide(self.a,self.pub,self.sign,rows,sequence,prev,observed)
    def test_replay_and_nonmonotonic(self):
        one,two,three=self.rows
        self.assertEqual(c.decide(self.a,self.pub,self.sign,[one,two],2,one["sha256"],[False,False]),[one,two])
        self.assertEqual(c.decide(self.a,self.pub,self.sign,self.rows,3,two["sha256"],[False,True]),self.rows)
        for rows,seq,prev,observed in (([one],3,one["sha256"],[False,True]),
            (self.rows,1,o.ZERO,[True,False]),(self.rows,2,one["sha256"],[False,False])):
            with self.assertRaises(ValueError):c.decide(self.a,self.pub,self.sign,rows,seq,prev,observed)
    def test_signature_and_anchor_binding(self):
        for rows in (list(reversed(self.rows)),[self.rows[0],self.rows[2]],
                     [self.rows[0],dict(self.rows[1],activation_authorized=True)]):
            with self.assertRaises(ValueError):c.chain_check(self.a,self.pub,rows)
        with self.assertRaises(ValueError):
            c.chain_check(dict(self.a,front_crl_pin=b.sha(b"new")),self.pub,self.rows)
    def test_exact_mount_inventory(self):
        for contents,want in (({"cert/":{"type":"cert"}},[True,False]),({},[False,False]),
                             ({"qe-destination/":{"type":"cert"}},[False,True])):
            with mock.patch.object(c,"call",return_value=(200,{"data":contents})):
                self.assertEqual(c.native_mounts(None,"fixture"),want)
        for result in ((403,{}),(200,{}),(200,{"data":{"cert/":{"type":"token"}}})):
            with mock.patch.object(c,"call",return_value=result):
                with self.assertRaises(ValueError):c.native_mounts(None,"fixture")
    def test_active_record_rejects_stale_and_bad_floor(self):
        with mock.patch.object(c,"read_chain",return_value=(self.a,self.pub,self.rows[:1])):
            with self.assertRaises(ValueError):c.active_record(self.root)
        with mock.patch.object(c,"read_chain",return_value=(self.a,self.pub,self.rows)), \
             mock.patch.object(c.c11,"trusted_public",return_value=b.encoded({"pin":self.rows[0]["sha256"]})):
            with self.assertRaises(ValueError):c.active_record(self.root)
    def test_gate_fails_closed(self):
        lock=self.root/"lock";lock.touch()
        gate=c.Gate(self.root,self.a,self.rows[-1])
        with mock.patch.object(c.c11,"lockfile",return_value=lock):
            with mock.patch.object(c,"active_record",side_effect=ValueError):
                with gate.admission(self.a) as active:self.assertIsNone(active)
            with mock.patch.object(c,"active_record",return_value=(self.a,self.rows[-1])):
                with gate.admission({}) as active:self.assertIsNone(active)
                with gate.admission(self.a) as active:self.assertEqual(active,self.a)
