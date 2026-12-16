from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
import base64
import hashlib
import http.client
import unittest
from quantedge import control_centre as d,phase16_report as p

class ControlCentreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=TemporaryDirectory();cls.addClassCleanup(tmp.cleanup)
        cls.root=Path(tmp.name);cls.bundle=cls.root/"bundle"
        p.create(cls.bundle)
        cls.pin=hashlib.sha256((cls.bundle/"packet.json").read_bytes()).hexdigest()
        cls.passwords={role:"test-only-"+role+"-password-2026" for role in d.ROLES}
        cls.credentials=cls.root/"credentials.json"
        d.provision(cls.credentials,cls.passwords)
        cls.record=d.load_credentials(cls.credentials)
        cls.snapshot=d.verified_overview(cls.bundle,cls.pin)
    def setUp(self):
        self.server=d.LocalServer(0,self.record,self.snapshot)
        self.thread=Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.addCleanup(self.server.server_close);self.addCleanup(self.thread.join,5);self.addCleanup(self.server.shutdown)
    def request(self,path="/",role=None,password=None,method="GET",headers=None):
        h=dict(headers or {})
        if role is not None:
            raw=role+":"+(self.passwords.get(role,"invalid-unknown-password") if password is None else password)
            h["Authorization"]="Basic "+base64.b64encode(raw.encode()).decode()
        c=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=10)
        try:
            c.request(method,path,headers=h);r=c.getresponse()
            return r.status,dict(r.getheaders()),r.read()
        finally:c.close()
    def test_authentication_and_verified_overview(self):
        status,h,_=self.request();self.assertEqual(status,401);self.assertIn("Basic",h["WWW-Authenticate"])
        status,h,b=self.request(role="viewer")
        self.assertEqual(status,200);self.assertIn(b"Verified at startup",b)
        self.assertIn(b"admissions blocked",b);self.assertIn(b"Simulated fills",b)
        self.assertEqual(h["Cache-Control"],"no-store")
        self.assertIn("frame-ancestors 'none'",h["Content-Security-Policy"])
    def test_role_matrix_and_navigation(self):
        for route,(_,roles) in d.ROUTES.items():
            for role in d.ROLES:
                self.assertEqual(self.request(route,role)[0],200 if role in roles else 403)
        body=self.request(role="viewer")[2]
        self.assertNotIn(b'href="/administration"',body)
        self.assertIn(b'href="/portfolio"',body)
        self.assertIn(b'aria-current="page"',body)
    def test_wrong_password_and_unknown_user(self):
        self.assertEqual(self.request(role="viewer",password="wrong-password-1234")[0],401)
        self.assertEqual(self.request(role="unknown")[0],401)
        self.assertEqual(self.request(headers={"Authorization":"Basic !!!"})[0],401)
    def test_no_write_or_arbitrary_routes(self):
        for method in ("POST","PUT","DELETE","PATCH","OPTIONS"):
            self.assertEqual(self.request(role="administrator",method=method)[0],405)
        for path in ("/api/activate","/../credentials.json","/?file=secret","/bundle/packet.json"):
            self.assertEqual(self.request(path,role="administrator")[0],404)
    def test_host_and_cross_origin_denied(self):
        for headers in ({"Host":"evil.invalid"},{"Origin":"http://evil.invalid"},{"Sec-Fetch-Site":"cross-site"}):
            self.assertEqual(self.request(role="viewer",headers=headers)[0],403)
    def test_rate_limit_and_expiry(self):
        self.server.failures=[d.time.monotonic()]*12
        self.assertEqual(self.request(role="viewer")[0],429)
        self.server.failures=[d.time.monotonic()-61]*12
        self.assertEqual(self.request(role="viewer")[0],200)
    def test_private_verifier_and_no_overwrite(self):
        raw=self.credentials.read_text()
        for password in self.passwords.values():self.assertNotIn(password,raw)
        self.assertEqual(self.credentials.stat().st_mode&0o777,0o600)
        with self.assertRaises(FileExistsError):d.provision(self.credentials,self.passwords)
        with TemporaryDirectory() as directory:
            path=Path(directory)/"bad.json";path.write_text(raw);path.chmod(0o644)
            with self.assertRaises(ValueError):d.load_credentials(path)
            link=Path(directory)/"link.json";link.symlink_to(self.credentials)
            with self.assertRaises(OSError):d.load_credentials(link)
    def test_snapshot_pin_and_read_only_css(self):
        with self.assertRaises(ValueError):d.verified_overview(self.bundle,"0"*64)
        status,h,body=self.request("/style.css",role="viewer")
        self.assertEqual(status,200);self.assertIn("text/css",h["Content-Type"])
        self.assertIn(b"focus-visible",body)
        self.assertEqual(self.server.server_address[0],"127.0.0.1")
        self.assertFalse(self.snapshot["research_admission"])
