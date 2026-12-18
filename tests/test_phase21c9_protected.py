"""Local protected-credential crypto and recovery contracts."""
from pathlib import Path
from unittest import mock
import tempfile
import unittest
from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c9_protected as c


class ProtectedContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.root=Path(cls.tmp.name)
        cls.cert=cls.root/"recipient.pem";cls.key=cls.root/"recipient.key"
        c.run_ssl("req","-x509","-newkey","rsa:3072","-nodes","-days","1","-subj","/CN=synthetic",
                  "-out",cls.cert,"-keyout",cls.key)
        cls.wrong=cls.root/"wrong.key"
        c.run_ssl("genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:3072","-out",cls.wrong)
        cls.signer=cls.root/"signer";cls.signer.mkdir();o.keypair(cls.signer)
        cls.pub=cls.signer/"public.pem"
        cls.recipient=c.recipient_pin(cls.cert)
        cls.raw=b"synthetic protected fixture value"
        cls.encrypted=c.envelope(cls.raw,cls.cert)
        cls.old=o.signed(cls.signer,c.ticket_body(1,b.sha(b"a"),b.sha(b"cp1"),b.sha(b"old"),cls.recipient,o.ZERO))
        cls.current=o.signed(cls.signer,c.ticket_body(2,b.sha(b"b"),b.sha(b"cp2"),b.sha(cls.encrypted),cls.recipient,cls.old["sha256"]))
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()

    def test_aead_profile_and_round_trip(self):
        c.envelope_profile(self.encrypted)
        self.assertNotIn(self.raw,self.encrypted)
        self.assertEqual(c.open_envelope(self.encrypted,self.cert,self.key),self.raw)
        self.assertNotEqual(c.envelope(self.raw,self.cert),self.encrypted)

    def test_ciphertext_tamper_and_wrong_key(self):
        bad=self.encrypted[:-1]+bytes([self.encrypted[-1]^1])
        for blob,key in ((bad,self.key),(self.encrypted,self.wrong)):
            with self.assertRaises(ValueError):c.open_envelope(blob,self.cert,key)

    def test_ticket_strict_signature(self):
        self.assertEqual(c.verify_ticket(self.pub,self.current,self.recipient),self.current)
        for bad in (dict(self.current,generation=1),dict(self.current,checkpoint_pin=b.sha(b"other")),
                    dict(self.current,signature="0"*128)):
            with self.assertRaises(ValueError):c.verify_ticket(self.pub,bad,self.recipient)

    def test_monotonic_update(self):
        self.assertEqual(c.advance(None,self.old),self.old)
        self.assertEqual(c.advance(self.old,self.current),self.current)
        self.assertEqual(c.advance(self.current,self.current),self.current)
        with self.assertRaises(ValueError):c.advance(self.current,self.old)
        with self.assertRaises(ValueError):c.advance(None,self.current)

    def test_exact_current_request(self):
        self.assertEqual(c.exact_request(c.request_for(self.current,"load",self.encrypted),self.current),self.encrypted)
        self.assertIsNone(c.exact_request(c.request_for(self.current),self.current))
        for bad in (c.request_for(self.old),dict(c.request_for(self.current),checkpoint_pin=self.old["checkpoint_pin"]),
                    c.request_for(self.current,"load",b"invalid")):
            with self.assertRaises(ValueError):c.exact_request(bad,self.current)

    def test_restore_rejects_stale_and_tampered(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);src=root/"backup";dst=root/"restore";src.write_bytes(self.encrypted)
            with self.assertRaises(ValueError):
                c.restore_envelope(src,dst,self.pub,self.old,self.recipient,self.current["sha256"])
            src.write_bytes(self.encrypted+b"x")
            with self.assertRaises(ValueError):
                c.restore_envelope(src,dst,self.pub,self.current,self.recipient,self.current["sha256"])
            self.assertFalse(dst.exists())

    def test_sealed_memory_file(self):
        with c.memory_file(self.raw) as path:
            self.assertEqual(Path(path).read_bytes(),self.raw)
            with self.assertRaises(OSError):Path(path).write_bytes(b"mutation")
        self.assertFalse(Path(path).exists())


class EvidenceContract(unittest.TestCase):
    def test_scope_and_source_exact(self):
        commit="a"*40;pins=[b.sha(str(i).encode()) for i in range(len(c.PIN_FIELDS))]
        report=c.receipt(commit,list(c.c7.CASES),list(c.c8.CASES),list(c.CASES),*pins)
        with mock.patch.object(c.h6,"validate_public"):
            self.assertEqual(c.verify(report,commit,b.sha(b.encoded(report)),Path("public.zip"))["native_cases"],48)
            for change in ({"production_protected_storage":True},{"actual_private_key_exported":True},
                           {"actual_cross_host_transfer":True},{"key_custodian_uid":c.c7.BROKER_UID},{"cases":[]},
                           {"current_ticket_pin":report["old_ticket_pin"]}):
                bad=dict(report,**change);bad.pop("sha256");bad=b.seal(bad)
                with self.assertRaises(ValueError):c.verify(bad,commit,b.sha(b.encoded(bad)),Path("public.zip"))

if __name__=="__main__":unittest.main()
