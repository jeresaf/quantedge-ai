import copy
import unittest

from quantedge.experiment_registry import digest
from quantedge.intelligence_architecture import rehearse,SCENARIOS
from quantedge.intelligence_checkpoint import view,validate,cancel_receipt
from quantedge.intelligence_specialists import run
from quantedge.intelligence_critics import review
from quantedge.intelligence_resolution import resolve,verify_resolution

def fixture(scenario,cursor=10,cancel=False):
    plan=rehearse(scenario)
    events=plan["events"][:cursor]
    if cancel:
        events=events+[cancel_receipt(plan,events)]
    state=view(plan,events,validate(plan,events))
    report=run(state)
    return state,report,review(state,report)

class DisagreementResolutionTests(unittest.TestCase):
    def test_all_complete_routes_and_veto_precedence(self):
        for scenario in SCENARIOS:
            state,report,assessment=fixture(scenario)
            result=resolve(state,report,assessment)
            self.assertEqual(result["disposition"],"FIXTURE_AGREEMENT_ONLY" if scenario=="nominal"
                             else "BLOCKED_SPECIALIST_VETO")
            self.assertFalse(result["integrity_failure"])
            if scenario!="nominal":
                self.assertTrue(result["review_required"])
                self.assertTrue(any(r["classification"]=="CORROBORATED_SPECIALIST_VETO"
                                    for r in result["disagreements"]))
            self.assertEqual(verify_resolution(state,report,assessment,result),result)

    def test_all_nonterminal_prefixes_and_early_strategy_challenge(self):
        for scenario in SCENARIOS:
            for cursor in range(10):
                result=resolve(*fixture(scenario,cursor))
                self.assertIn(result["disposition"],("INCOMPLETE","BLOCKED_SPECIALIST_VETO",
                                                     "BLOCKED_CRITIC_CHALLENGE"))
        result=resolve(*fixture("validation_veto",4))
        self.assertEqual(result["disposition"],"BLOCKED_CRITIC_CHALLENGE")
        self.assertEqual(result["recorded_veto_roles"],[])
        self.assertEqual(result["disagreements"][0]["classification"],"SUBSTANTIVE_CRITIC_OBJECTION")

    def test_cancellation_and_existing_veto_preserved(self):
        for cursor in range(10):
            result=resolve(*fixture("nominal",cursor,True))
            self.assertEqual(result["disposition"],"CANCELLED")
            self.assertTrue(result["cancellation_preserved"])
        result=resolve(*fixture("risk_veto",6,True))
        self.assertEqual(result["disposition"],"BLOCKED_SPECIALIST_VETO")
        self.assertTrue(result["cancellation_preserved"])
        self.assertEqual(result["recorded_veto_roles"],["RISK"])

    def test_governance_precedence_over_veto_and_tampered_report(self):
        state,report,_=fixture("risk_veto")
        report["production_admission"]=True
        report["sha256"]=digest({k:v for k,v in report.items() if k!="sha256"})
        result=resolve(state,report,review(state,report))
        self.assertEqual(result["disposition"],"BLOCKED_EVIDENCE_INTEGRITY")
        self.assertEqual(result["recorded_veto_roles"],["RISK"])
        self.assertTrue(result["integrity_failure"])
        self.assertIn("EVIDENCE_INTEGRITY_FAILURE",
                      {r["classification"] for r in result["disagreements"]})

    def test_forged_critic_and_resolution_rejected(self):
        state,report,assessment=fixture("nominal")
        result=resolve(state,report,assessment)
        bad=copy.deepcopy(assessment)
        bad["findings"][0]["status"]="CHALLENGE"
        bad["sha256"]=digest({k:v for k,v in bad.items() if k!="sha256"})
        with self.assertRaises(ValueError):
            resolve(state,report,bad)
        result["override_authorized"]=True
        result["sha256"]=digest({k:v for k,v in result.items() if k!="sha256"})
        with self.assertRaises(ValueError):
            verify_resolution(state,report,assessment,result)

    def test_frozen_authority_and_disagreement_hash_chain(self):
        for scenario in SCENARIOS:
            result=resolve(*fixture(scenario))
            for k in ("override_authorized","retry_authorized","holdout_accessed",
                      "research_admission","production_admission"):
                self.assertIs(result[k],False)
            for k in ("model_calls","economic_evaluations","real_orders"):
                self.assertEqual(result[k],0)
            self.assertEqual(result["promotion"],"BLOCKED")
            previous=digest({"classification":result["classification"],
                             "checkpoint_sha256":result["checkpoint_sha256"],
                             "assessment_sha256":result["assessment_sha256"]})
            for item in result["disagreements"]:
                self.assertEqual(item["previous"],previous)
                self.assertEqual(item["sha256"],digest({k:v for k,v in item.items() if k!="sha256"}))
                previous=item["sha256"]
            self.assertEqual(result["head"],previous)
