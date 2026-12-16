from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import base64
import hashlib
import http.client
import unittest
from quantedge import control_centre as d,control_read_models as m,control_views as views
from quantedge import phase15_report as research,phase16_report as paper
from quantedge.experiment_registry import canonical

class ReadModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=TemporaryDirectory();cls.addClassCleanup(tmp.cleanup)
        cls.root=Path(tmp.name);cls.bundle=cls.root/"bundle"
        paper.create(cls.bundle)
        cls.pin=hashlib.sha256((cls.bundle/"packet.json").read_bytes()).hexdigest()
        cls.research=cls.root/"research.json"
        cls.research.write_text(canonical(research.qualification())+"\n")
        cls.rpin=hashlib.sha256(cls.research.read_bytes()).hexdigest()
        cls.snapshot=m.load(cls.bundle,cls.pin,cls.research,cls.rpin)
        cls.passwords={role:"fixture-password-"+role for role in d.ROLES}
        cls.credentials=d.credential_record(cls.passwords)
    def test_verified_intelligence_and_risk_veto(self):
        a,b=self.snapshot["intelligence"]
        self.assertEqual((a["status"],b["status"]),("COMPLETE","VETOED"))
        self.assertEqual((a["gate"],b["gate"]),("ALLOW_FIXED_FIXTURE","DENY"))
        self.assertEqual(len(a["roles"]),10)
        self.assertEqual(a["message_count"],len(a["messages"]))
        self.assertEqual(a["acknowledged_count"],0)
    def test_research_and_portfolio_inventory(self):
        r=self.snapshot["research"];p=self.snapshot["portfolio"]
        self.assertEqual((r["observations"],r["features"],r["folds"]),(26,52,5))
        self.assertEqual(len(r["missing_references"]),12)
        self.assertEqual(r["economic_evaluations"],0)
        self.assertEqual((len(p["fills"]),len(p["lifecycle"]),len(p["recoveries"])),(4,6,4))
        self.assertTrue(all(x["restored_equal"] for x in p["recoveries"]))
    def test_bad_pins_and_read_only_evidence(self):
        before={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in self.bundle.iterdir()}
        self.assertEqual(self.snapshot,m.load(self.bundle,self.pin,self.research,self.rpin))
        self.assertEqual(before,{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in self.bundle.iterdir()})
        with self.assertRaises(ValueError):m.load(self.bundle,"0"*64,self.research,self.rpin)
        with self.assertRaises(ValueError):m.research_view(self.research,"0"*64)
    def test_html_escaping_and_table_semantics(self):
        s=views.table("<script>",("A",),[("<img onerror=x>",)])
        self.assertNotIn("<script>",s);self.assertNotIn("<img",s)
        self.assertIn("&lt;script&gt;",s);self.assertIn('scope="col"',s)
    def test_actual_http_module_access(self):
        with d.LocalServer(0,self.credentials,self.snapshot) as server:
            worker=Thread(target=server.serve_forever,daemon=True);worker.start()
            try:
                for route,role,status,expected in (
                        ("/intelligence","auditor",200,b"Logical communication"),
                        ("/research","administrator",200,b"Unresolved protocol requirements"),
                        ("/portfolio","viewer",200,b"Simulated holdings"),
                        ("/intelligence","viewer",403,b"Role denied"),
                        ("/research","viewer",403,b"Role denied")):
                    token=base64.b64encode((role+":"+self.passwords[role]).encode()).decode()
                    conn=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=10)
                    try:
                        conn.request("GET",route,headers={"Authorization":"Basic "+token})
                        res=conn.getresponse();self.assertEqual(res.status,status)
                        self.assertIn(expected,res.read())
                    finally:conn.close()
            finally:server.shutdown();worker.join(5)
