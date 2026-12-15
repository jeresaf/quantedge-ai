import unittest
from quantedge.prospective_risk import policy, review, qualification, ASSETS, LOSS_LIMITS

class ProspectiveRiskTests(unittest.TestCase):
    def test_policy_is_not_authority(self):
        p=policy()
        self.assertEqual(p["aggregate_limit_bps"],1000)
        self.assertEqual(p["asset_limit_bps"],600)
        for k in ("capital_allocated","execution_authorized","research_admission","auto_resume","auto_liquidation"):
            self.assertIs(p[k],False)

    def test_fixture_qualification(self):
        r=qualification()
        self.assertEqual(r,qualification())
        self.assertEqual(len(r["cases"]),12)
        self.assertEqual(sum(x["result"]["status"]=="BLOCKED" for x in r["cases"]),9)
        for case in r["cases"]:
            self.assertFalse(case["result"]["reservation_created"])
            self.assertFalse(case["result"]["execution_authorized"])
            self.assertEqual(case["result"]["real_orders"],0)

    def test_pending_buys_and_cash(self):
        a,b=ASSETS
        r=review({a:200,b:100},{a:100,b:100},{a:300,b:200},705,dict.fromkeys(LOSS_LIMITS,0))
        self.assertEqual(r["gross_units"],1000)
        self.assertEqual(r["cash_reservation_units"],705)
        self.assertEqual(r["status"],"FIXTURE_RISK_ARITHMETIC_ACCEPTED")

    def test_malformed_or_negative_inputs(self):
        a,b=ASSETS
        z={a:0,b:0}
        base=dict(held=z,pending=z,proposed=z,cash=0,losses=dict.fromkeys(LOSS_LIMITS,0))
        for change in (dict(held={a:-1,b:0}),dict(pending={a:True,b:0}),
                       dict(proposed={a:1}),dict(cash=True),dict(losses={}),
                       dict(data_ok=1),dict(suspended=None)):
            with self.subTest(change=change):
                with self.assertRaises(ValueError):
                    review(**(base|change))
