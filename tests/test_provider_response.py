import unittest
from unittest.mock import patch
from quantedge.provider_response import policy,review,reference,qualification
from quantedge.provider_adapter import configuration
from quantedge.provider_readiness import state,reseal
from quantedge.intelligence_providers import encode,decode
from quantedge.experiment_registry import canonical

class ProviderResponseTests(unittest.TestCase):
    def test_policy(self):
        p=policy()
        self.assertFalse(p["accepted_product_is_authority"])
        self.assertEqual(p["actual_calls_ceiling"],0)
        self.assertEqual(p["actual_spend_ceiling"],0)

    def test_qualification(self):
        r=qualification()
        self.assertEqual(r,qualification())
        self.assertEqual((len(r["cases"]),r["accepted"],r["denied"]),(104,36,68))
        self.assertFalse(r["provider_connected"])
        for row in r["cases"]:
            self.assertFalse(row["result"]["workflow_advanced"])
            self.assertFalse(row["result"]["execution_authorized"])

    def test_denial_does_not_echo_input(self):
        c=configuration()
        s=state("nominal")
        req,raw=reference(s,"SUPERVISOR")
        obj=decode(raw)
        marker="FABRICATED_UNAUTHORIZED_PAYLOAD"
        obj["product"]["extra"]=marker
        r=review(encode(c),c["sha256"],s,"SUPERVISOR",req,reseal(obj))
        self.assertEqual(r["status"],"DENY")
        self.assertIsNone(r["accepted_product"])
        self.assertIsNone(r["response_sha256"])
        self.assertNotIn(marker,canonical(r))

    def test_preflight_denials_do_not_validate_response(self):
        c=configuration()
        s=state("nominal")
        req,raw=reference(s,"SUPERVISOR")
        with patch("quantedge.provider_response.validate_response") as validate:
            for config,head,checkpoint,role,request in (
                (encode(c),"0"*64,s,"SUPERVISOR",req),
                (encode(c),c["sha256"],state("data_gap"),"EXECUTION",req),
                (encode(c),c["sha256"],s,"SUPERVISOR",b"{}")):
                r=review(config,head,checkpoint,role,request,raw)
                self.assertEqual(r["status"],"DENY")
            validate.assert_not_called()

    def test_valid_veto_not_execution_authority(self):
        c=configuration()
        s=state("risk_veto")
        req,raw=reference(s,"RISK")
        r=review(encode(c),c["sha256"],s,"RISK",req,raw)
        self.assertEqual(r["status"],"ACCEPT_FIXTURE_PRODUCT")
        self.assertEqual(r["route_status"],"FIXTURE_VETO")
        self.assertEqual(r["accepted_product"]["decision"],"VETO")
        self.assertFalse(r["execution_authorized"])
