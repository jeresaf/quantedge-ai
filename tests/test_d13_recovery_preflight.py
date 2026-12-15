import unittest
from unittest.mock import patch
from deployment import d13_recovery_preflight as pre
from deployment import r9_recovery_witness as w

H="a"*64
J="b"*64
TOOLS={"age":H,"age-keygen":J}
RECIPIENT="age1"+"q"*58

class D4PreflightTests(unittest.TestCase):
    @patch.object(pre,"tool_hashes",return_value=TOOLS)
    @patch.object(w,"public_der",side_effect=lambda pem:pem)
    def test_registration_and_plan(self,der,tools):
        s=pre.registration("source","operator-a","host-a",b"source")
        d=pre.registration("destination","operator-b","host-b",b"destination")
        raw=pre.make_plan(s,d,b"source",b"destination",RECIPIENT,H)
        p=w.validate_plan(raw,w.sha(raw))
        self.assertEqual(p["roles"]["source"]["tool_sha256"],TOOLS)
        self.assertEqual(p["challenge"],H)
        self.assertNotIn("role",p["roles"]["source"])

    @patch.object(w,"public_der",side_effect=lambda pem:pem)
    def test_reject_same_host_and_wrong_key(self,der):
        s={"role":"source","operator_id":"a","host_id":"a",
           "signing_key_sha256":w.sha(b"s"),"tool_sha256":TOOLS}
        d={"role":"destination","operator_id":"b","host_id":"a",
           "signing_key_sha256":w.sha(b"d"),"tool_sha256":TOOLS}
        with self.assertRaisesRegex(ValueError,"host_id"):
            pre.make_plan(s,d,b"s",b"d",RECIPIENT,H)
        d["host_id"]="b"
        with self.assertRaisesRegex(ValueError,"key mismatch"):
            pre.make_plan(s,d,b"s",b"wrong",RECIPIENT,H)
        with self.assertRaises(ValueError):
            pre.make_plan(s,d,b"s",b"d",RECIPIENT,"0"*64)

    @patch.object(pre,"tool_hashes",return_value=TOOLS)
    def test_invalid_role_and_label(self,tools):
        for role,operator in (("unknown","a"),("source","bad label")):
            with self.assertRaises(ValueError):
                pre.registration(role,operator,"host",b"not-a-key")
