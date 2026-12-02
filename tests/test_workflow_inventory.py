from copy import deepcopy
from pathlib import Path
import unittest
from quantedge.workflow_inventory import load,summarize
from quantedge.research_program import catalog

ROOT=Path(__file__).resolve().parents[1]/"evidence"
class WorkflowInventoryTests(unittest.TestCase):
    def setUp(self):
        self.inventory=load(ROOT/"workflow-inventory-v1.json")
        self.programme=catalog(ROOT/"research-program-v1.json")
    def test_retained_counts_and_unknowns(self):
        r=summarize(self.inventory,self.programme)
        self.assertEqual(r["research_runs_reviewed"],31)
        self.assertEqual(r["explicit_logged_evaluation_executions"],706)
        self.assertEqual(r["economic_execution_count"],246)
        self.assertEqual(r["additional_economic_executions"],128)
        self.assertEqual(r["failed_runs_unresolved_attempt_counts"],2)
        self.assertEqual(r["predictive_reports_without_explicit_count"],2)
        self.assertIsNone(r["effective_independent_trials"])
        self.assertEqual(r["new_attempts_authorized"],0)
    def test_duplicate_execution_rejected(self):
        d=deepcopy(self.inventory);d["runs"].append(deepcopy(d["runs"][0]))
        with self.assertRaisesRegex(ValueError,"duplicate"): summarize(d,self.programme)
    def test_missing_original_study_rejected(self):
        d=deepcopy(self.inventory);d["runs"]=[r for r in d["runs"] if r["run"]!=self.programme["studies"][0]["run"]]
        with self.assertRaisesRegex(ValueError,"missing or ambiguous"): summarize(d,self.programme)
    def test_unknown_predictive_count_not_fabricated(self):
        d=deepcopy(self.inventory);r=next(r for r in d["runs"] if r["kind"]=="predictive" and r["reports"])
        r["reports"][0]["attempts"]=1
        with self.assertRaisesRegex(ValueError,"unexpected explicit"): summarize(d,self.programme)
