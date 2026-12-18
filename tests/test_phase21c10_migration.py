"""Migration contract tests; distinct Linux UIDs and native runtime are CI-only."""
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c9_protected as c9
from deployment import phase21c10_migration as c

class MigrationContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.root=Path(cls.tmp.name)
        cls.signers={};cls.pubs={}
        for name in ("source","authority","destination"):
            p=cls.root/name;p.mkdir();o.keypair(p);cls.signers[name]=p;cls.pubs[name]=p/"public.pem"
        cls.cert=cls.root/"recipient.pem";cls.key=cls.root/"recipient.key"
        c9.run_ssl("req","-x509","-newkey","rsa:3072","-nodes","-days","1","-subj","/CN=fixture",
                   "-keyout",cls.key,"-out",cls.cert)
        cls.raw=c9.envelope(b"synthetic fixture payload",cls.cert)
        cls.a=c.validate_anchor({"classification":"QE21C10_STAGED_MIGRATION_ANCHOR_V1","epoch":1,"transfer_id":"a"*32,
            "source_host":"fixture-host-a","destination_host":"fixture-host-b","generation":2,
            "source_ticket_pin":b.sha(b"ticket"),"checkpoint_pin":b.sha(b"checkpoint"),
            "binding_sha256":b.sha(b"binding"),"source_envelope_sha256":b.sha(b"source envelope"),
            "source_recipient_pin":b.sha(b"source cert"),"destination_recipient_pin":c9.recipient_pin(cls.cert),
            **{name+"_pin" if name=="authority" else name+"_signer_pin":b.sha(p.read_bytes()) for name,p in cls.pubs.items()}})
        cls.req=o.signed(cls.signers["authority"],c.request_body(cls.a))
        cls.ex=o.signed(cls.signers["source"],c.export_body(cls.a,cls.req,b.sha(cls.raw)))
        cls.ap=o.signed(cls.signers["authority"],c.approval_body(cls.a,cls.req,cls.ex))
        cls.stage=o.signed(cls.signers["destination"],c.stage_body(cls.a,cls.req,cls.ex,cls.ap))
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()

    def test_request_exact_anchor(self):
        self.assertEqual(c.validate_request(self.a,self.pubs,self.req),self.req)
        for k,v in (("checkpoint_pin",b.sha(b"stale checkpoint")),("destination_recipient_pin",self.a["source_recipient_pin"]),("epoch",2)):
            bad=o.signed(self.signers["authority"],dict(c.request_body(self.a),**{k:v}))
            with self.assertRaises(ValueError):c.validate_request(self.a,self.pubs,bad)

    def test_recipient_and_ciphertext(self):
        c.validate_export(self.a,self.pubs,self.req,self.ex,self.raw)
        self.assertEqual(c9.open_envelope(self.raw,self.cert,self.key),b"synthetic fixture payload")
        with self.assertRaises(ValueError):c.validate_export(self.a,self.pubs,self.req,self.ex,self.raw[:-1]+bytes([self.raw[-1]^1]))
        with self.assertRaises(ValueError):c.validate_export(self.a,self.pubs,self.req,dict(self.ex,signature="0"*128),self.raw)

    def test_approval_external_pin(self):
        self.assertEqual(c.validate_approval(self.a,self.pubs,self.req,self.ex,self.ap,self.ap["sha256"]),self.ap)
        with self.assertRaises(ValueError):c.validate_approval(self.a,self.pubs,self.req,self.ex,self.ap,b.sha(b"wrong external pin"))
        with self.assertRaises(ValueError):c.validate_approval(self.a,self.pubs,self.req,self.ex,dict(self.ap,signature="0"*128),self.ap["sha256"])

    def test_source_generation_fence(self):
        new=dict(generation=2,sha256=self.a["source_ticket_pin"],checkpoint_pin=self.a["checkpoint_pin"],
                 binding_sha256=self.a["binding_sha256"],envelope_sha256=self.a["source_envelope_sha256"],
                 recipient_pin=self.a["source_recipient_pin"])
        c.source_exact(self.a,new,b"source envelope")
        for bad in (dict(new,generation=1),dict(new,sha256=b.sha(b"stale ticket"))):
            with self.assertRaises(ValueError):c.source_exact(self.a,bad,b"source envelope")
        with self.assertRaises(ValueError):c.source_exact(self.a,new,b"stale envelope")

    def test_durable_one_publication(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"state"
            pending=path.with_name(".state.pending");pending.write_bytes(b"interrupted encrypted staging")
            c.publish(path,b.encoded({"ciphertext":"synthetic"}))
            self.assertFalse(pending.exists())
            self.assertEqual(c.state_read(path),{"ciphertext":"synthetic"})
            with self.assertRaises(ValueError):c.publish(path,b"replacement")

    def test_signed_stage_no_activation(self):
        c.checked(self.pubs["destination"],self.stage,c.STAGE_FIELDS,c.stage_body(self.a,self.req,self.ex,self.ap))
        bad=o.signed(self.signers["destination"],dict(c.stage_body(self.a,self.req,self.ex,self.ap),activation_authorized=True))
        with self.assertRaises(ValueError):c.checked(self.pubs["destination"],bad,c.STAGE_FIELDS,c.stage_body(self.a,self.req,self.ex,self.ap))

    def test_public_protocol_parent_and_report(self):
        fields=[b.sha(("baseline"+str(i)).encode()) for i in range(len(c9.PIN_FIELDS))]
        source=dict(zip(c9.PIN_FIELDS,fields))
        source.update({"current_ticket_pin":self.a["source_ticket_pin"],"checkpoint_pin":self.a["checkpoint_pin"],
                       "replacement_binding_sha256":self.a["binding_sha256"],"current_envelope_sha256":self.a["source_envelope_sha256"],
                       "recipient_certificate_pin":self.a["source_recipient_pin"]})
        commit="a"*40
        parent=c9.receipt(commit,list(c9.c7.CASES),list(c9.c8.CASES),list(c9.CASES),*[source[k] for k in c9.PIN_FIELDS])
        records={"anchor":self.a,"request":self.req,"export":self.ex,"approval":self.ap,"stage":self.stage,
                 "public_keys":{k:p.read_text() for k,p in self.pubs.items()}}
        report=c.receipt(commit,parent,list(c.CASES),records)
        with mock.patch.object(c9.h6,"validate_public"):
            self.assertEqual(c.verify(report,commit,b.sha(b.encoded(report)),Path("synthetic.zip"))["case_count"],len(c.CASES))
            for change in ({"destination_activation_authorized":True},{"actual_physical_cross_host_transfer":True},{"case_count":0}):
                bad=dict(report,**change);bad.pop("sha256");bad=b.seal(bad)
                with self.assertRaises(ValueError):c.verify(bad,commit,b.sha(b.encoded(bad)),Path("synthetic.zip"))
        with self.assertRaises(ValueError):c.records_check(dict(parent,current_ticket_pin=b.sha(b"different ticket")),records)

if __name__=="__main__":unittest.main()
