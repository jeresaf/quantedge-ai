import copy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from quantedge.experiment_registry import digest
from quantedge.intelligence_architecture import SCENARIOS
from quantedge.intelligence_checkpoint import create,advance
from quantedge.intelligence_messaging import project,verify_transcript,accept_message

def next_state(path,state,cancel=False):
    return advance(path,state["cursor"],state["head"],cancel=cancel)

class IntelligenceMessagingTests(unittest.TestCase):
    def test_all_scenarios_and_prefixes(self):
        with TemporaryDirectory() as tmp:
            for scenario in SCENARIOS:
                path=Path(tmp)/scenario
                state=create(path,scenario)
                old=[]
                for cursor in range(11):
                    transcript=project(state)
                    messages=transcript["messages"]
                    self.assertEqual(messages[:len(old)],old)
                    self.assertEqual(verify_transcript(state,transcript),transcript)
                    accepted=[]
                    for message in messages:
                        accepted=accept_message(state,accepted,message)
                    self.assertEqual(accepted,messages)
                    self.assertEqual(len({m["sha256"] for m in messages}),len(messages))
                    self.assertEqual(transcript["real_orders"],0)
                    self.assertFalse(transcript["production_admission"])
                    old=messages
                    if cursor<10:
                        state=next_state(path,state)
                self.assertEqual(len(old),17)

    def test_cancellation_monitor_only_consumes_completed_prefix(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"fixture.db"
            state=create(path,"nominal")
            for _ in range(3):
                state=next_state(path,state)
            before=project(state)["messages"]
            state=next_state(path,state,cancel=True)
            after=project(state)["messages"]
            self.assertEqual(after[:len(before)],before)
            monitor=after[len(before):]
            self.assertEqual(len(monitor),3)
            self.assertTrue(all(m["recipient"]=="MONITOR" for m in monitor))
            self.assertEqual([m["sender"] for m in monitor],
                             [e["role"] for e in state["events"][:-1]])
            self.assertEqual(project(state)["checkpoint_status"],"CANCELLED")

    def test_duplicate_order_and_cross_task_rejected(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            states=[]
            for scenario in ("nominal","risk_veto"):
                path=root/scenario
                state=create(path,scenario)
                for _ in range(4):
                    state=next_state(path,state)
                states.append(state)
            a,b=states
            m=project(a)["messages"]
            with self.assertRaises(PermissionError):
                accept_message(a,[],m[1])
            accepted=accept_message(a,[],m[0])
            with self.assertRaises(PermissionError):
                accept_message(a,accepted,m[0])
            with self.assertRaises(PermissionError):
                accept_message(b,[],m[0])
            self.assertEqual(accepted,[m[0]])

    def test_rehashed_sender_recipient_and_payload_tamper_rejected(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"fixture.db"
            state=create(path,"nominal")
            for _ in range(3):
                state=next_state(path,state)
            transcript=project(state)
            for field,value in (("sender","RISK"),("recipient","EXECUTION"),
                                ("type","EXECUTE_ORDER"),("sender_status","APPROVED"),
                                ("sender_receipt_sha256","0"*64),("payload","unbounded")):
                incoming=copy.deepcopy(transcript["messages"][0])
                incoming[field]=value
                incoming["sha256"]=digest({k:v for k,v in incoming.items() if k!="sha256"})
                with self.assertRaises(PermissionError):
                    accept_message(state,[],incoming)
            bad=copy.deepcopy(transcript)
            bad["production_admission"]=True
            bad["sha256"]=digest({k:v for k,v in bad.items() if k!="sha256"})
            with self.assertRaises(ValueError):
                verify_transcript(state,bad)

    def test_no_messages_before_dependencies_exist(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"fixture.db"
            state=create(path,"nominal")
            self.assertEqual(project(state)["messages"],[])
            state=next_state(path,state)
            self.assertEqual(project(state)["messages"],[])
            with self.assertRaises(PermissionError):
                accept_message(state,[],{})

    def test_invalid_checkpoint_and_invalid_prefix_rejected(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"fixture.db"
            state=create(path,"nominal")
            for _ in range(3):
                state=next_state(path,state)
            messages=project(state)["messages"]
            with self.assertRaises(ValueError):
                accept_message(state,[messages[1]],messages[0])
            state["holdout_accessed"]=True
            with self.assertRaises(ValueError):
                project(state)
