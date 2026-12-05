from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest
from quantedge.provider_gateway import UsageLedger,OpenAIProvider
from quantedge.experiment_registry import canonical
from quantedge.agent_contracts import FixtureProvider

REQUEST=canonical({"schema":1,"instruction":"research","symbol":"BTCUSDT","interval":"1h",
                   "allowed_candidates":[{"family":"trend","window":3,"threshold":"0.02"}],
                   "sources":[{"source_id":"note","text":"test"}]})
def response(**extra):
    obj={"status":"completed","model":"exact-test-model","error":None,"usage":{"input_tokens":50,"output_tokens":100,"total_tokens":150},
         "output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":FixtureProvider().propose(REQUEST)}]}]}
    obj.update(extra);return canonical(obj).encode()

class GatewayTests(unittest.TestCase):
    def test_opt_in_budget_and_no_replay(self):
        with TemporaryDirectory() as t:
            path=Path(t)/"ledger.sqlite3";ledger=UsageLedger(path,"exact-test-model",max_calls=1)
            with self.assertRaises(PermissionError): OpenAIProvider(ledger,key="test")
            calls=[]
            def fake(body,key):
                obj=json.loads(body);self.assertEqual(obj["tools"],[]);self.assertFalse(obj["store"])
                self.assertEqual(obj["model"],"exact-test-model")
                self.assertEqual(key,"test-secret");self.assertNotIn(b"test-secret",body)
                calls.append(body);return response()
            p=OpenAIProvider(ledger,allow_paid=True,key="test-secret",send=fake)
            self.assertEqual(p.propose(REQUEST),FixtureProvider().propose(REQUEST))
            with self.assertRaises(PermissionError): p.propose(REQUEST)
            self.assertEqual(len(calls),1)
            self.assertEqual(ledger.inspect()[0]["status"],"OK")
            self.assertEqual(ledger.inspect()[0]["usage"]["total_tokens"],150)
            self.assertNotIn(b"test-secret",path.read_bytes())
            with self.assertRaises(ValueError): UsageLedger(path,"exact-test-model",max_calls=2)
    def test_failed_and_overrun(self):
        for result,status in ((response(status="incomplete"),"FAILED_OR_UNKNOWN"),
                               (response(usage={"input_tokens":50,"output_tokens":5000,"total_tokens":5050}),"OVER_BUDGET"),
                               (response(output=[{"type":"function_call"}]),"FAILED_OR_UNKNOWN"),
                               (response(model="different"),"FAILED_OR_UNKNOWN")):
            with self.subTest(status=status),TemporaryDirectory() as t:
                ledger=UsageLedger(Path(t)/"ledger.sqlite3","exact-test-model")
                p=OpenAIProvider(ledger,allow_paid=True,key="test",send=lambda *_:result)
                with self.assertRaises(RuntimeError): p.propose(REQUEST)
                self.assertEqual(ledger.inspect()[0]["status"],status)
                with self.assertRaises(PermissionError): p.propose(REQUEST)
    def test_transport_error_is_redacted_and_counted(self):
        with TemporaryDirectory() as t:
            ledger=UsageLedger(Path(t)/"ledger.sqlite3","exact-test-model")
            def broken(*args): raise OSError("sensitive detail")
            p=OpenAIProvider(ledger,allow_paid=True,key="test",send=broken)
            with self.assertRaisesRegex(RuntimeError,"provider request rejected or unresolved"): p.propose(REQUEST)
            self.assertEqual(ledger.inspect()[0]["status"],"FAILED_OR_UNKNOWN")
