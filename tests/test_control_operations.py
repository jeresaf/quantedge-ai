"""Process-local audit tests; no real credentials or external service."""
from threading import Thread
import base64
import http.client
import unittest
from quantedge import control_centre as d

class OperationsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.passwords={r:"fixture-password-"+r for r in d.ROLES}
        cls.record=d.credential_record(cls.passwords)
    def setUp(self):
        self.server=d.LocalServer(0,self.record,{"snapshot_status":"VERIFIED_AT_STARTUP",
            "packet_sha256":"0"*64,"overview":{"source_review_vetoes":1,"verified_recovery_copies":4}})
        t=Thread(target=self.server.serve_forever,daemon=True);t.start()
        self.addCleanup(self.server.server_close);self.addCleanup(t.join,5);self.addCleanup(self.server.shutdown)
    def request(self,path,role=None,method="GET",password=None):
        headers={}
        if role:
            token=base64.b64encode((role+":"+(password or self.passwords[role])).encode()).decode()
            headers["Authorization"]="Basic "+token
        conn=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=10)
        try:
            conn.request(method,path,headers=headers);res=conn.getresponse()
            return res.status,res.read()
        finally:conn.close()
    def test_audit_access_and_redaction(self):
        self.assertEqual(self.request("/operations","viewer")[0],403)
        self.assertEqual(self.request("/secret-query?token=fixture-secret","administrator")[0],404)
        self.assertEqual(self.request("/operations","auditor",password="fixture-wrong-secret")[0],401)
        status,body=self.request("/operations","auditor")
        self.assertEqual(status,200);self.assertIn(b"Local request audit",body)
        self.assertIn(b"UNRECOGNIZED",body);self.assertIn(b"UNAUTHENTICATED",body)
        self.assertNotIn(b"fixture-secret",body);self.assertNotIn(b"fixture-wrong-secret",body)
        self.assertEqual([x["status"] for x in self.server.audit],[403,404,401,200])
    def test_admin_role_and_write_denial(self):
        self.assertEqual(self.request("/administration","auditor")[0],403)
        status,body=self.request("/administration","administrator")
        self.assertEqual(status,200);self.assertIn(b"Read-only permission matrix",body)
        self.assertEqual(self.request("/operations","administrator","POST")[0],405)
        self.assertEqual(self.server.audit[-1]["role"],"UNAUTHENTICATED")
    def test_bounded_audit_sequence(self):
        for _ in range(d.AUDIT_LIMIT+10):self.server.record("UNKNOWN","/private-secret","invalid",404)
        view=self.server.audit_view()
        self.assertEqual(view["retained"],d.AUDIT_LIMIT)
        self.assertEqual(view["total"],d.AUDIT_LIMIT+10)
        self.assertEqual(view["events"][0]["sequence"],11)
        self.assertEqual(view["events"][-1]["route"],"UNRECOGNIZED")
        self.assertEqual(view["events"][-1]["method"],"OTHER")
