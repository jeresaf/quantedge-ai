import copy
import unittest

from quantedge.experiment_registry import digest
from quantedge.intelligence_architecture import rehearse,SCENARIOS
from quantedge.intelligence_checkpoint import view,validate,cancel_receipt
from quantedge.intelligence_specialists import run
from quantedge.intelligence_providers import (prepare,rehearse_provider,validate_response,
    select_provider,encode,decode,MAX_BYTES,PROVIDER)

def fixture(scenario,cursor=10,cancel=False):
    plan=rehearse(scenario)
    events=plan["events"][:cursor]
    if cancel:
        events=events+[cancel_receipt(plan,events)]
    return view(plan,events,validate(plan,events))

def rehash(obj):
    obj["sha256"]=digest({k:v for k,v in obj.items() if k!="sha256"})
    return obj

class OfflineProviderTests(unittest.TestCase):
    def test_all_recorded_roles_and_frozen_authority(self):
        counts=[]
        for scenario in SCENARIOS:
            s=fixture(scenario)
            count=0
            for row in run(s)["outputs"]:
                if row["status"]=="NOT_ROUTED":
                    with self.assertRaises(PermissionError):
                        rehearse_provider(s,row["role"])
                    continue
                result=rehearse_provider(s,row["role"])
                self.assertEqual(result["response"]["product"],row["output"])
                self.assertEqual(result,rehearse_provider(s,row["role"]))
                self.assertEqual(result["mock_invocations"],1)
                self.assertEqual(result["model_calls"],0)
                self.assertFalse(result["provider_connected"])
                self.assertFalse(result["production_admission"])
                self.assertFalse(result["research_admission"])
                self.assertEqual(result["real_orders"],0)
                count+=1
            counts.append(count)
        self.assertEqual(counts,[10,3,6,7])

    def test_provider_allowlist_and_absent_role(self):
        s=fixture("nominal",1)
        for name in ("openai","anthropic","gemini","xai","local",None):
            with self.assertRaises(PermissionError):
                rehearse_provider(s,"SUPERVISOR",name)
        for role in ("RISK","MONITOR","unknown"):
            with self.assertRaises(PermissionError):
                rehearse_provider(s,role)

    def test_cancelled_monitor(self):
        for cursor in range(10):
            s=fixture("nominal",cursor,True)
            result=rehearse_provider(s,"MONITOR")
            self.assertTrue(result["response"]["product"]["cancelled"])
            self.assertEqual(result["response"]["product"]["recorded_roles"],cursor)

    def test_request_substitution_and_response_replay(self):
        s=fixture("nominal")
        request,_,_=prepare(s,"SUPERVISOR")
        response=select_provider(PROVIDER).complete(encode(request))
        self.assertEqual(validate_response(s,"SUPERVISOR",request,response),decode(response))
        forged=copy.deepcopy(request)
        forged["action"]="execute_order"
        rehash(forged)
        with self.assertRaises(ValueError):
            validate_response(s,"SUPERVISOR",forged,response)
        other,_,_=prepare(s,"MARKET_INTELLIGENCE")
        with self.assertRaises(ValueError):
            validate_response(s,"MARKET_INTELLIGENCE",other,response)

    def test_rehashed_authority_and_usage_denied(self):
        s=fixture("nominal")
        result=rehearse_provider(s,"SUPERVISOR")
        for field,value in (("execution_allowed",True),("external_data_allowed",0)):
            bad=copy.deepcopy(result["response"])
            bad["product"][field]=value
            with self.assertRaises(PermissionError):
                validate_response(s,"SUPERVISOR",result["request"],encode(rehash(bad)))
        bad=copy.deepcopy(result["response"])
        bad["external_model_calls"]=1
        with self.assertRaises(PermissionError):
            validate_response(s,"SUPERVISOR",result["request"],encode(rehash(bad)))

    def test_bounded_noncanonical_responses(self):
        s=fixture("nominal")
        result=rehearse_provider(s,"SUPERVISOR")
        for raw in (b"x"*(MAX_BYTES+1),b"{}",encode(result["response"])+b" "):
            with self.assertRaises(ValueError):
                validate_response(s,"SUPERVISOR",result["request"],raw)
