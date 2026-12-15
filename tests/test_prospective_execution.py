import unittest
from quantedge.prospective_execution import contract, review_event, review_alignment, qualification, POLICIES, GRID

class ProspectiveExecutionTests(unittest.TestCase):
    def test_no_authority(self):
        p=contract()
        self.assertEqual(p["analysis_plan"]["economic_slots"],18)
        self.assertEqual(p["analysis_plan"]["paired_diagnostics"],24)
        self.assertIsNone(p["evaluation_window"])
        self.assertEqual(p["new_attempts_authorized"],0)
        self.assertFalse(p["execution_authorized"])
        self.assertFalse(p["research_admission"])

    def test_deterministic_qualification(self):
        r=qualification()
        self.assertEqual(r,qualification())
        self.assertEqual(len(r["accounting_cases"]),11)
        self.assertEqual(len(r["alignment_cases"]),5)
        self.assertEqual(sum(x["result"]["status"]=="BLOCKED" for x in r["accounting_cases"]),5)
        self.assertEqual(sum(x["result"]["status"]=="BLOCKED" for x in r["alignment_cases"]),4)
        self.assertEqual(r["economic_evaluations"],0)

    def test_buy_sell_cost_identity_and_rejection(self):
        buy=review_event("BUY",1004,0,10,100,40,26)
        self.assertEqual(buy["after"],dict(cash=0,holding=10,marked_units=1000))
        sell=review_event("SELL",0,10,10,100,40,26)
        self.assertEqual(sell["after"],dict(cash=996,holding=0,marked_units=996))
        denied=review_event("BUY",1003,0,10,100,40,26)
        self.assertEqual(denied["before"],denied["after"])
        self.assertFalse(denied["fill_created"])
        self.assertEqual(denied["applied_fixture_cost"],0)

    def test_invalid_event(self):
        base=dict(side="BUY",cash=1004,held=0,quantity=10,unit_value=100,cost_bps=40,fill_hour=26)
        for changes in (dict(cash=True),dict(held=-1),dict(unit_value=0),dict(quantity=0),
                        dict(cost_bps=30),dict(side="SHORT"),dict(fill_hour=True),
                        dict(observation_ok=1),dict(quantity=1000000)):
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):
                    review_event(**(base|changes))

    def test_invalid_alignment(self):
        base=dict.fromkeys(POLICIES,GRID)
        for bad in ({},base|{"cash":list(GRID)},base|{"cash":(25,26,27,True)},
                    base|{"cash":GRID+(29,)}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    review_alignment(bad)
