from copy import deepcopy
from pathlib import Path
import unittest
from deployment.protocol_review import load
from deployment.global_comparison_review import aggregate
from quantedge.experiment_registry import digest
from quantedge.paired_inference import holm_exact

class GlobalComparisonTests(unittest.TestCase):
    def setUp(self):
        self.p=load(Path(__file__).resolve().parents[1]/"evidence/prospective-protocol-draft-v1.json")
        self.records=[]
        for asset in self.p["assets"]:
            for cost in self.p["cost_scenarios"]:
                for baseline in self.p["benchmarks"]:
                    i=len(self.records)
                    ns={24:1+i*2,168:2+i*2}
                    adj=holm_exact(ns,2000)
                    r={"classification":"EXPLORATORY_BOOTSTRAP_APPROXIMATION_ONLY",
                       "null":"mean candidate-minus-baseline net periodic return <= 0",
                       "baseline":baseline,"family":["fixture"],"family_size":2,
                       "observations":672,"start":"2024-01-01T00:00:00+00:00",
                       "end":"2024-01-28T23:00:00+00:00","blocks":[24,168],"draws":1999,"seed":17,
                       "comparisons":[{"candidate":"fixture","block":b,"mean_paired_return":0.001,
                                       "exceedances":n-1,"raw_p_approx":n/2000,"holm_p_approx":adj[b]/2000}
                                      for b,n in ns.items()],
                       "input_sha256":digest({"fixture":i}),"historical_trial_family_complete":False,
                       "confirmatory_inference":False,"promotion":"BLOCKED"}
                    r["report_sha256"]=digest(r)
                    self.records.append({"asset":asset,"cost":cost["name"],"benchmark":baseline,"report":r})

    def resign(self,r):
        r.pop("report_sha256")
        r["report_sha256"]=digest(r)

    def test_global_exact_family(self):
        out=aggregate(self.p,self.records)
        self.assertEqual(out["family_size"],24)
        by_raw={r["raw_numerator"]:r["global_holm_numerator"] for r in out["comparisons"]}
        self.assertEqual(by_raw[1],24)
        self.assertEqual(by_raw[12],156)
        self.assertEqual(by_raw[24],156)
        self.assertEqual(out["denominator"],2000)
        self.assertEqual(out["promotion"],"BLOCKED")
        self.assertFalse(out["confirmatory_inference"])
        self.assertEqual(out,aggregate(self.p,list(reversed(self.records))))

    def test_missing_duplicate_and_tampered(self):
        with self.assertRaises(ValueError):aggregate(self.p,self.records[:-1])
        with self.assertRaises(ValueError):aggregate(self.p,self.records[:-1]+self.records[:1])
        records=deepcopy(self.records);records[0]["report"]["comparisons"][0]["exceedances"]=10
        with self.assertRaisesRegex(ValueError,"digest"):aggregate(self.p,records)
        self.resign(records[0]["report"])
        with self.assertRaisesRegex(ValueError,"probability"):aggregate(self.p,records)

    def test_local_correction_and_axis_mismatch(self):
        records=deepcopy(self.records);r=records[0]["report"];r["comparisons"][0]["holm_p_approx"]=0.99
        self.resign(r)
        with self.assertRaisesRegex(ValueError,"correction"):aggregate(self.p,records)
        records=deepcopy(self.records);r=records[1]["report"]
        r.update(start="2024-02-01T00:00:00+00:00",end="2024-02-28T23:00:00+00:00")
        self.resign(r)
        with self.assertRaisesRegex(ValueError,"axis mismatch"):aggregate(self.p,records)

    def test_candidate_mismatch(self):
        records=deepcopy(self.records);r=records[1]["report"];r["family"]=["other"];self.resign(r)
        with self.assertRaisesRegex(ValueError,"candidate identity"):aggregate(self.p,records)
