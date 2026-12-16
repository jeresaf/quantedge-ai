import unittest
from unittest.mock import patch
from subprocess import CompletedProcess
from deployment import phase20_review_queue as q
from deployment.r7_advisory_scope_review import EXPECTED

class VendorQueueTests(unittest.TestCase):
    def report(self):
        def row(k,engine="HISTORICAL_R5"):
            i,p,v=k
            return {"id":i,"package":p,"version":v,"observations":[{"engine":engine,"severity":"HIGH","reported_fix":None}],
                    "disposition":"OPEN_UNVERIFIED","waived":False}
        return {"security_gate":"BLOCKED","verified_fixes":0,"verified_not_affected":0,"waivers":0,
                "historical_blocking_occurrences":len(EXPECTED),"image_id":"fixture",
                "review_rows":[row(k) for k in sorted(EXPECTED)]+[row(("CVE-fixture","a","1.2-1"),"TRIVY")]}
    def tracker(self,fixed):
        return {"source-a":{"CVE-fixture":{"releases":{"trixie":{"status":"resolved","fixed_version":fixed}}}}}
    @patch('deployment.phase20_review_queue.subprocess.run')
    def test_source_version_comparison(self,run):
        run.side_effect=[CompletedProcess([],1),CompletedProcess([],0)]
        self.assertEqual(q.advisory_status(self.tracker("1.2-2"),"source-a","1.2-1","CVE-fixture")["assessment"],
                         "TRACKER_REPORTS_NEWER_FIX")
        self.assertEqual(q.advisory_status(self.tracker("1.2-1"),"source-a","1.2-1","CVE-fixture")["assessment"],
                         "TRACKER_REPORTS_INSTALLED_FIXED")
        self.assertEqual(run.call_args_list[0].args[0],["dpkg","--compare-versions","1.2-1","ge","1.2-2"])
        self.assertEqual(run.call_args_list[1].args[0],["dpkg","--compare-versions","1.2-1","ge","1.2-1"])
    def test_missing_vendor_never_cleared(self):
        self.assertEqual(q.advisory_status({"other":{}},"source-a","1.2-1","CVE-fixture")["assessment"],
                         "TRACKER_COVERAGE_MISSING")
    @patch('deployment.phase20_review_queue.subprocess.run',return_value=CompletedProcess([],0))
    def test_cross_scope_deduplication_keeps_instances(self,run):
        reports={s:self.report() for s in q.SCOPES}
        tables={s:{"a":("1.2-1","source-a","1.2-1")} for s in q.SCOPES}
        r=q.queue(reports,tables,self.tracker("1.2-1"))
        self.assertEqual(r["distinct_review_rows"],11)
        self.assertEqual(r["distinct_source_advisories"],1)
        self.assertEqual(len(r["source_advisories"][0]["affected_instances"]),2)
        self.assertTrue(all(x["disposition"]=="OPEN_UNVERIFIED" and not x["waived"] for x in r["rows"]))
        self.assertEqual(r["scope_occurrence_counts"]["HISTORICAL_RUNTIME_DISPOSITION_REQUIRED"],20)
    def test_missing_historical_blocker_denied(self):
        reports={s:self.report() for s in q.SCOPES};reports["dashboard"]["review_rows"].pop(0)
        with self.assertRaises(ValueError):q.queue(reports,{s:{} for s in q.SCOPES},self.tracker("1.2-1"))

    @patch('deployment.phase20_review_queue.subprocess.run',side_effect=FileNotFoundError("dpkg"))
    def test_missing_debian_tool_fails_closed(self,run):
        with self.assertRaises(FileNotFoundError):
            q.advisory_status(self.tracker("1.2-1"),"source-a","1.2-1","CVE-fixture")
