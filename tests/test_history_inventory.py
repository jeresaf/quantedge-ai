from pathlib import Path
import unittest
from deployment.history_inventory import pages,reconcile_metadata,WORKFLOWS
from quantedge.workflow_inventory import load
from quantedge.research_program import catalog

ROOT=Path(__file__).resolve().parents[1]/"evidence"

class HistoryMetadataTests(unittest.TestCase):
    def test_pagination_duplicate_rejected(self):
        with self.assertRaisesRegex(ValueError,"inconsistent"):
            pages(lambda _:{"total_count":2,"items":[{"id":1},{"id":1}]},"test","items")
    def test_pagination_incomplete_rejected(self):
        with self.assertRaisesRegex(ValueError,"incomplete"):
            pages(lambda _:{"total_count":1,"items":[]},"test","items")
    def test_unobserved_rerun_remains_unknown(self):
        inventory=load(ROOT/"workflow-inventory-v1.json")
        old=inventory["runs"][0]
        rid=old["run"]
        def meta(n):
            return {"id":rid,"run_attempt":n,"head_sha":old["commit"],"event":"push",
                    "status":"completed","conclusion":"success"}
        def get(url):
            path=url.split("?")[0]
            if path=="workflows":
                return {"total_count":1,"workflows":[{"id":1,"path":".github/workflows/research-campaign.yml"}]}
            if path=="workflows/1/runs":
                return {"total_count":1,"workflow_runs":[meta(2)]}
            if path==f"runs/{rid}/artifacts":
                return {"total_count":0,"artifacts":[]}
            if path==f"runs/{rid}/attempts/1":return meta(1)
            if path.endswith("/jobs"):
                return {"total_count":1,"jobs":[{"id":old["job"] if "/1/" in path else old["job"]+1}]}
            raise AssertionError(path)
        r=reconcile_metadata(inventory,catalog(ROOT/"research-program-v1.json"),get)
        self.assertEqual(r["counts"],{"MATCHED":1,"CONFLICT":0,"MISSING":1})
        self.assertEqual(r["run_attempts"][0]["explicit_logged_evaluations"],20)
        self.assertIsNone(r["run_attempts"][1]["explicit_logged_evaluations"])
        self.assertEqual(len(r["missing_target_workflows"]),len(WORKFLOWS)-1)
        self.assertEqual(r["new_attempts_authorized"],0)
        self.assertFalse(r["holdout_release_authorized"])
        self.assertIsNone(r["effective_independent_trials"])
