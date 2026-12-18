"""Local contract tests; the real native qualification requires hosted namespaces."""
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from deployment import phase21b_boundary as b
from deployment import phase21c6_openbao as c6
from deployment import phase21c6_hosted as h

class NativeBinding(unittest.TestCase):
    def test_real_public_certificate_and_runtime_pin_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp)
            front,back=t/"front.pem",t/"back.pem"
            for cert in (front,back):
                c6.openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                           "-subj","/CN=fixture-only","-keyout",t/(cert.stem+".key"),"-out",cert)
            crl=t/"crl"; crl.write_bytes(b"fixture CRL bytes")
            ctx,tls=object(),object()
            f=(object(),front,c6.leaf_pin(front)); bk=(ctx,back,c6.leaf_pin(back))
            token="synthetic-fixture-only"
            server=SimpleNamespace(upstream={"gateway":(ctx,token)},tls=tls,pins={f[2]:"gateway","other":"auditor"})
            m=c6.RuntimeBinding(server,f,bk,tls,crl)
            active={"front_pin":f[2],"backend_pin":bk[2],"crl_digest":b.sha(crl.read_bytes()),"token_digest":c6.token_digest(token)}
            self.assertTrue(m(active))
            server.upstream["gateway"]=(ctx,"retired-fixture")
            self.assertFalse(m(active))
            server.upstream["gateway"]=(object(),token)
            self.assertFalse(m(active))
            server.upstream["gateway"]=(ctx,token)
            server.tls=object()
            self.assertFalse(m(active))
            server.tls=tls
            server.pins["unexpected"]="gateway"
            self.assertFalse(m(active))
            del server.pins["unexpected"]
            self.assertTrue(m(active))
            crl.write_bytes(b"tampered")
            self.assertFalse(m(active))

class FaultControl(unittest.TestCase):
    def test_exact_inventory(self):
        seq=h.FaultSequence()
        for item in c6.FAULTS:
            self.assertEqual(seq.command({"fault":item}),item)
        seq.complete()
        with self.assertRaises(ValueError):
            seq.command({"fault":c6.FAULTS[-1]})
    def test_restricted_and_complete(self):
        seq=h.FaultSequence()
        for invalid in ({"fault":"start-witness"},{"fault":c6.FAULTS[0],"pid":1},[],{"cmd":"stop-witness"}):
            with self.assertRaises(ValueError):
                seq.command(invalid)
        with self.assertRaises(ValueError):
            seq.complete()

class Receipt(unittest.TestCase):
    def setUp(self):
        self.commit="a"*40
        self.rows=[{"case":n, "http_status":v[0]} if isinstance(v,tuple) else {"case":n,v:True}
                   for n,v in c6.CASES]
        self.pins=[b.sha(str(i).encode()) for i in range(4)]
        self.report=c6.receipt(self.commit,self.rows,*self.pins)
    def test_strict_inventory(self):
        self.assertEqual(c6.verify_nested(self.report,self.commit),self.report)
    def test_reject_status_or_duplicate(self):
        for rows in ([dict(self.rows[0],http_status=500)]+self.rows[1:],self.rows[:1]+self.rows[:-1]):
            with self.assertRaises(ValueError):
                c6.verify_nested(c6.receipt(self.commit,rows,*self.pins),self.commit)
    def test_reject_unearned_authority_or_wrong_pin(self):
        for delta in ({"promotion":"PASS"},{"actual_cross_host_transfer":True},{"independent_execution_attestation":True},
                      {"initial_binding_sha256":self.pins[1]}, {"source_sha256":{}}):
            r=dict(self.report,**delta)
            r.pop("sha256")
            with self.assertRaises(ValueError):
                c6.verify_nested(b.seal(r),self.commit)
        with self.assertRaises(ValueError):
            c6.verify_nested(self.report,"b"*40)

if __name__=="__main__":
    unittest.main()
