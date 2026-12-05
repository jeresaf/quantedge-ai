from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from http.client import HTTPConnection
import json
import unittest
from quantedge.admin import snapshot,publish,load,server
from quantedge.portfolio_journal import PortfolioJournal
from test_portfolio import frame,policy

class AdminTests(unittest.TestCase):
    def test_read_existing_does_not_mutate(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/"p.sqlite3"
            with self.assertRaises(ValueError): PortfolioJournal.read_existing(p,policy())
            self.assertFalse(p.exists())
            j=PortfolioJournal(p,policy());j.apply("f0",frame(0))
            before=p.read_bytes()
            reader=PortfolioJournal.read_existing(p,policy())
            self.assertEqual(reader.inspect(),j.inspect())
            with self.assertRaises(PermissionError): reader.apply("f1",frame(1))
            self.assertEqual(p.read_bytes(),before)

    def test_snapshot_and_tamper(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp);j=PortfolioJournal(p/"p.sqlite3",policy());j.apply("f0",frame(0))
            envelope=snapshot(j);publish(p/"snapshot.json",envelope)
            self.assertEqual(load(p/"snapshot.json")["portfolio"],j.inspect()["state"])
            envelope["payload"]["execution_authorized"]=True
            (p/"snapshot.json").write_text(json.dumps(envelope))
            with self.assertRaises(ValueError): load(p/"snapshot.json")
    def test_http_boundary(self):
        with TemporaryDirectory() as tmp:
            p=Path(tmp);j=PortfolioJournal(p/"p.sqlite3",policy());j.apply("f0",frame(0))
            publish(p/"s.json",snapshot(j))
            with server(p/"s.json",0) as http:
                thread=Thread(target=http.serve_forever,daemon=True);thread.start()
                def call(method,path,headers=None):
                    c=HTTPConnection("127.0.0.1",http.server_port,timeout=3)
                    try:
                        c.request(method,path,headers=headers or {})
                        r=c.getresponse();return r.status,dict(r.getheaders()),r.read()
                    finally:c.close()
                try:
                    status,h,body=call("GET","/")
                    self.assertEqual(status,200);self.assertIn(b"Research control centre",body)
                    self.assertIn("frame-ancestors 'none'",h["Content-Security-Policy"])
                    self.assertEqual(call("GET","/dashboard.js")[0],200)
                    for key in ("status","portfolio","research","strategies","feeds"):
                        status,_,body=call("GET","/api/"+key)
                        self.assertEqual(status,200);self.assertFalse(json.loads(body)["execution_authorized"])
                    self.assertEqual(call("POST","/api/portfolio")[0],405)
                    self.assertEqual(call("GET","/api/status",{"Host":"attacker.invalid"})[0],403)
                    self.assertEqual(call("GET","/../admin.py")[0],404)
                    (p/"s.json").unlink()
                    self.assertEqual(call("GET","/api/status")[0],503)
                finally:
                    http.shutdown();thread.join(3)
