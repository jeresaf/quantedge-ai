import copy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from quantedge.experiment_registry import digest
from quantedge.intelligence_architecture import SCENARIOS
from quantedge.intelligence_checkpoint import create,advance
from quantedge.intelligence_specialists import run,verify_outputs

def fixture(root,scenario,steps=10,cancel=False):
    path=root/scenario
    state=create(path,scenario)
    for _ in range(steps):
        state=advance(path,state["cursor"],state["head"])
    if cancel:
        state=advance(path,state["cursor"],state["head"],cancel=True)
    return state

class SpecialistAdapterTests(unittest.TestCase):
    def test_all_routes_and_veto_outputs(self):
        with TemporaryDirectory() as tmp:
            for scenario,count in (("nominal",10),("data_gap",3),("validation_veto",6),("risk_veto",7)):
                state=fixture(Path(tmp),scenario)
                report=run(state)
                self.assertEqual(report["fixture_adapter_invocations"],count)
                self.assertEqual(len(report["outputs"]),10)
                by_role={r["role"]:r for r in report["outputs"]}
                self.assertTrue(all(r["output"] is None for r in report["outputs"] if r["status"]=="NOT_ROUTED"))
                if scenario=="nominal":
                    self.assertEqual(by_role["PORTFOLIO"]["output"]["slots"],2)
                    self.assertFalse(by_role["EXECUTION"]["output"]["simulation_performed"])
                elif scenario=="data_gap":
                    self.assertEqual(by_role["MARKET_INTELLIGENCE"]["output"]["present_slots"],2)
                elif scenario=="validation_veto":
                    self.assertEqual(by_role["VALIDATION"]["output"]["missing_fields"],["stop_condition"])
                else:
                    self.assertEqual(by_role["RISK"]["output"]["decision"],"VETO")
                self.assertEqual(verify_outputs(state,report),report)
    def test_deterministic_outputs_and_prefixes(self):
        with TemporaryDirectory() as tmp:
            for scenario in SCENARIOS:
                path=Path(tmp)/scenario
                state=create(path,scenario)
                prefix=[]
                for cursor in range(11):
                    report=run(state)
                    self.assertEqual(report,run(state))
                    self.assertEqual(report["outputs"][:len(prefix)],prefix)
                    prefix=report["outputs"]
                    if cursor<10:
                        state=advance(path,state["cursor"],state["head"])
    def test_cancel_monitor_does_not_run_remaining_roles(self):
        with TemporaryDirectory() as tmp:
            state=fixture(Path(tmp),"nominal",3,cancel=True)
            report=run(state)
            self.assertEqual(report["fixture_adapter_invocations"],4)
            self.assertEqual(report["outputs"][-1]["role"],"MONITOR")
            self.assertTrue(report["outputs"][-1]["output"]["cancelled"])
    def test_output_dependency_hashes(self):
        with TemporaryDirectory() as tmp:
            report=run(fixture(Path(tmp),"nominal"))
            seen={}
            for row in report["outputs"]:
                self.assertEqual(row["input_output_sha256"],{r:seen[r] for r in row["input_output_sha256"]})
                self.assertEqual(row["sha256"],digest({k:v for k,v in row.items() if k!="sha256"}))
                seen[row["role"]]=row["sha256"]
            self.assertEqual(len(report["outputs"][-1]["input_output_sha256"]),9)
    def test_tampered_report_and_checkpoint_rejected(self):
        with TemporaryDirectory() as tmp:
            state=fixture(Path(tmp),"nominal")
            bad=copy.deepcopy(run(state))
            bad["outputs"][0]["output"]["execution_allowed"]=True
            bad["sha256"]=digest({k:v for k,v in bad.items() if k!="sha256"})
            with self.assertRaises(ValueError):
                verify_outputs(state,bad)
            state["events"][0]["action"]="execute_order"
            with self.assertRaises(ValueError):
                run(state)
    def test_frozen_authority(self):
        with TemporaryDirectory() as tmp:
            for scenario in SCENARIOS:
                r=run(fixture(Path(tmp),scenario))
                for key in ("model_calls","economic_evaluations","real_orders"):
                    self.assertEqual(r[key],0)
                self.assertFalse(r["production_admission"])
                self.assertFalse(r["holdout_accessed"])
                self.assertEqual(r["promotion"],"BLOCKED")
