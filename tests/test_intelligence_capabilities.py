import copy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from quantedge.intelligence_architecture import rehearse,SCENARIOS
from quantedge.intelligence_checkpoint import view,validate
from quantedge.intelligence_specialists import run,ADAPTERS
from quantedge.intelligence_capabilities import validate_output,authorize_inputs
from quantedge.intelligence_orchestrator import create,snapshot,advance

def full(scenario):
    plan=rehearse(scenario)
    return view(plan,plan["events"],validate(plan,plan["events"]))

class SpecialistCapabilityTests(unittest.TestCase):
    def test_all_role_products_accept_exact_reference(self):
        for scenario in SCENARIOS:
            rows=run(full(scenario))["outputs"]
            for i,row in enumerate(rows):
                self.assertEqual(validate_output(row["role"],row["action"],scenario,row["status"],
                    row["output"],prior=rows[:i],checkpoint_status=full(scenario)["status"]),row["output"])

    def test_unknown_fields_and_authority_rejected(self):
        for row in run(full("nominal"))["outputs"]:
            product=copy.deepcopy(row["output"])
            product["external_tool"]="not_allowed"
            with self.assertRaises(PermissionError):
                validate_output(row["role"],row["action"],"nominal",row["status"],product)
        row=run(full("nominal"))["outputs"][0]
        for field,value in (("execution_allowed",True),("external_data_allowed",0),("mode","LIVE")):
            product={**row["output"],field:value}
            with self.assertRaises(PermissionError):
                validate_output(row["role"],row["action"],"nominal",row["status"],product)

    def test_wrong_action_and_skipped_product_rejected(self):
        with self.assertRaises(PermissionError):
            validate_output("SUPERVISOR","execute_order","nominal","DESIGN_ROUTED",{})
        with self.assertRaises(PermissionError):
            validate_output("RESEARCH","draft_hypothesis","data_gap","NOT_ROUTED",{})
        with self.assertRaises(PermissionError):
            validate_output("RISK","review_limits","risk_veto","DESIGN_ROUTED",{})

    def test_parent_substitution_and_wrong_receipt_rejected(self):
        state=full("nominal")
        row=run(state)["outputs"][0]
        event=state["events"][1]
        authorize_inputs(event,"nominal",{"SUPERVISOR":row},[row],state["status"])
        forged=copy.deepcopy(row)
        forged["output"]["execution_allowed"]=True
        with self.assertRaises(PermissionError):
            authorize_inputs(event,"nominal",{"SUPERVISOR":forged},[row],state["status"])
        bad=copy.deepcopy(event)
        bad["input_receipts"]["SUPERVISOR"]="0"*64
        with self.assertRaises(PermissionError):
            authorize_inputs(bad,"nominal",{"SUPERVISOR":row},[row],state["status"])
        with self.assertRaises(PermissionError):
            authorize_inputs(event,"nominal",{},[row],state["status"])

    def test_bad_adapter_output_aborts_atomic_transition(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"fixture.db"
            state=create(path,"nominal")
            with patch.dict(ADAPTERS,{"SUPERVISOR":lambda *_:{"execution_allowed":True}}):
                with self.assertRaises(PermissionError):
                    advance(path,state["cursor"],state["head"])
            self.assertEqual(snapshot(path),state)
            after=advance(path,state["cursor"],state["head"])
            self.assertEqual(after["cursor"],1)

    def test_numeric_types_and_veto_value_rejected(self):
        row=run(full("nominal"))["outputs"][1]
        bad={**row["output"],"present_slots":3.0}
        with self.assertRaises(PermissionError):
            validate_output(row["role"],row["action"],"nominal",row["status"],bad)
        risk=next(r for r in run(full("risk_veto"))["outputs"] if r["role"]=="RISK")
        with self.assertRaises(PermissionError):
            validate_output("RISK",risk["action"],"risk_veto",risk["status"],
                            {**risk["output"],"decision":"DESIGN_ACCEPTED"})
