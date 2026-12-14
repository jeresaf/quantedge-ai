import copy
import unittest

from quantedge.experiment_registry import digest
from quantedge.intelligence_architecture import rehearse,SCENARIOS
from quantedge.intelligence_checkpoint import view,validate,cancel_receipt
from quantedge.intelligence_specialists import run
from quantedge.intelligence_critics import review,verify_review

def state(scenario,cursor=10,cancel=False):
    plan=rehearse(scenario)
    events=plan["events"][:cursor]
    if cancel:
        events=events+[cancel_receipt(plan,events)]
    return view(plan,events,validate(plan,events))

def codes(assessment):
    return {code for row in assessment["findings"] for code in row["finding_codes"]}

def row(report,role):
    return next(r for r in report["outputs"] if r["role"]==role)

class CriticTests(unittest.TestCase):
    def test_nominal_and_veto_scenarios(self):
        expected={"data_gap":"OBSERVATION_GAP","validation_veto":"VALIDATION_REQUIREMENTS_UNMET",
                  "risk_veto":"FIXTURE_CONSTRAINT_UNMET"}
        for scenario in SCENARIOS:
            s=state(scenario)
            result=review(s,run(s))
            self.assertEqual(result["critic_checks"],6)
            self.assertEqual(result["findings"][-1]["status"],"PASS")
            if scenario=="nominal":
                self.assertEqual(result["status"],"NO_FIXTURE_CHALLENGE")
                self.assertFalse(codes(result))
            else:
                self.assertEqual(result["status"],"CHALLENGED")
                self.assertIn(expected[scenario],codes(result))
            self.assertFalse(result["production_admission"])
            self.assertEqual(result["real_orders"],0)

    def test_prefixes_never_mistaken_for_completed_review(self):
        for scenario in SCENARIOS:
            for cursor in range(10):
                s=state(scenario,cursor)
                a=review(s,run(s))
                self.assertIn(a["status"],("REVIEW_INCOMPLETE","CHALLENGED"))
                self.assertEqual(a,review(s,run(s)))

    def test_cancellation_and_unavailable_roles(self):
        s=state("nominal",2,cancel=True)
        a=review(s,run(s))
        self.assertEqual(a["status"],"CANCELLED_REVIEW")
        self.assertEqual(a["findings"][1]["status"],"NOT_AVAILABLE")
        s=state("data_gap")
        a=review(s,run(s))
        self.assertEqual(a["findings"][1]["status"],"NOT_ROUTED")

    def test_rehashed_semantic_tampering_challenged(self):
        s=state("nominal")
        report=run(s)
        row(report,"MARKET_INTELLIGENCE")["output"]["present_slots"]=1
        row(report,"VALIDATION")["output"]["decision"]="VETO"
        row(report,"RISK")["output"]["fixture_work_items"]=4
        for r in report["outputs"]:
            r["sha256"]=digest({k:v for k,v in r.items() if k!="sha256"})
        report["sha256"]=digest({k:v for k,v in report.items() if k!="sha256"})
        result=review(s,report)
        self.assertEqual(result["status"],"CHALLENGED")
        self.assertTrue({"OBSERVATION_COMPLETENESS_INCONSISTENT","VALIDATION_DECISION_INCONSISTENT",
                         "RISK_DECISION_INCONSISTENT","SPECIALIST_REFERENCE_MISMATCH"}<=codes(result))

    def test_authority_and_cross_task_report_rejected_by_governance(self):
        s=state("nominal")
        report=run(state("risk_veto"))
        report["production_admission"]=True
        report["model_calls"]=False
        a=review(s,report)
        self.assertTrue({"SPECIALIST_REFERENCE_MISMATCH","AUTHORITY_BOUNDARY_VIOLATION"}<=codes(a))
        self.assertFalse(a["production_admission"])
        self.assertEqual(a["model_calls"],0)

    def test_invalid_inventory_and_critic_tampering(self):
        s=state("nominal")
        report=run(s)
        a=review(s,report)
        self.assertEqual(verify_review(s,report,a),a)
        bad=copy.deepcopy(a)
        bad["findings"][0]["status"]="CHALLENGE"
        with self.assertRaises(ValueError):
            verify_review(s,report,bad)
        report["outputs"][1]=copy.deepcopy(report["outputs"][0])
        with self.assertRaises(ValueError):
            review(s,report)
