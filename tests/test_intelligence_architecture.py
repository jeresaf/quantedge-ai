import unittest
from quantedge.admission import AdmissionBlocked,require_open
from quantedge.experiment_registry import digest
from quantedge.intelligence_architecture import architecture,authorize_design,rehearse,ROLES,MONITOR,SCENARIOS

class IntelligenceArchitectureTests(unittest.TestCase):
    def test_graph_and_fixed_capabilities(self):
        p=architecture()
        self.assertEqual(len(p["roles"]),10)
        self.assertFalse(any(p["authority"].values()))
        seen=set()
        for r in ROLES:
            self.assertLessEqual(set(r.requires),seen)
            self.assertEqual(authorize_design(r.name,r.action),r)
            seen.add(r.name)
        self.assertEqual(authorize_design(MONITOR.name,MONITOR.action),MONITOR)
        for role in ("SUPERVISOR","EXECUTION","RESEARCH","UNKNOWN"):
            for action in ("trade","evaluate","read_holdout","call_provider","submit_order","grant_admission"):
                with self.assertRaises(PermissionError):authorize_design(role,action)
        with self.assertRaises(PermissionError):authorize_design("RESEARCH","draft_simulation")

    def test_deterministic_nominal_receipts(self):
        r=rehearse()
        self.assertEqual(r,rehearse())
        self.assertEqual(r["outcome"],"DESIGN_ROUTE_COMPLETE")
        previous=digest(r["task"]);seen={}
        for i,e in enumerate(r["events"],1):
            self.assertEqual(e["seq"],i)
            self.assertEqual(e["previous"],previous)
            self.assertEqual(digest({k:v for k,v in e.items() if k!="sha256"}),e["sha256"])
            self.assertTrue(all(seen[k]==v for k,v in e["input_receipts"].items()))
            previous=e["sha256"];seen[e["role"]]=previous
        self.assertEqual(r["head"],previous)
        self.assertEqual(digest({k:v for k,v in r.items() if k!="sha256"}),r["sha256"])

    def test_veto_propagates_and_monitor_always_routes(self):
        for scenario,stop in (("data_gap","MARKET_INTELLIGENCE"),("validation_veto","VALIDATION"),("risk_veto","RISK")):
            with self.subTest(scenario=scenario):
                r=rehearse(scenario)
                statuses={e["role"]:e["status"] for e in r["events"]}
                self.assertEqual(statuses[stop],"FIXTURE_VETO")
                self.assertEqual(statuses["EXECUTION"],"NOT_ROUTED")
                self.assertEqual(statuses["LEARNING"],"NOT_ROUTED")
                self.assertEqual(statuses["MONITOR"],"DESIGN_ROUTED")
                self.assertEqual(r["outcome"],"ROUTE_BLOCKED")

    def test_no_authority_or_evaluations_in_any_fixture(self):
        for s in SCENARIOS:
            r=rehearse(s)
            for key in ("agent_implementations_invoked","model_calls","economic_evaluations","real_orders"):
                self.assertEqual(r[key],0)
            self.assertFalse(r["holdout_accessed"])
            self.assertFalse(r["production_admission"])
            self.assertEqual(r["promotion"],"BLOCKED")
        with self.assertRaises(AdmissionBlocked):require_open()
        with self.assertRaises(ValueError):rehearse("real_market")
