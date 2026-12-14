import copy
import unittest

from quantedge.experiment_registry import digest
from quantedge.intelligence_architecture import rehearse
from quantedge.intelligence_checkpoint import view,validate
from quantedge.intelligence_providers import (decode,encode,prepare,select_provider,
    validate_response,PROVIDER,MAX_DEPTH,MAX_MEMBERS,MAX_STRING)

def state():
    plan=rehearse("nominal")
    return view(plan,plan["events"],validate(plan,plan["events"]))

def rehash(obj):
    obj["sha256"]=digest({k:v for k,v in obj.items() if k!="sha256"})
    return obj

class ProviderParsingTests(unittest.TestCase):
    def test_duplicate_fields_at_every_level(self):
        for raw in (b'{"a":1,"a":2}',b'{"a":{"b":1,"b":2}}',
                    b'{"a":[{"b":1,"b":1}]}',b'{"a":1,"\\u0061":2}'):
            with self.subTest(raw=raw),self.assertRaisesRegex(ValueError,"duplicate"):
                decode(raw)

    def test_encoding_and_numeric_rejections(self):
        for raw in (b'{"a":NaN}',b'{"a":Infinity}',b'{"a":-Infinity}',
                    b'{"a":1.0}',b'{"a":1e999}',b'{"a":1000001}',b'{"a":12345678901234567890}',
                    b'{"a":"\\ud800"}',b'{"a":"\\u0000"}',b'{"a":"\\u202e"}',
                    b'{"a":"\xff"}',b'\xef\xbb\xbf{}',b'{}{}',b'{"a":1,}',b'[]'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                decode(raw)
        self.assertEqual(decode(encode({"a":True,"b":-1000000,"c":None})),
                         {"a":True,"b":-1000000,"c":None})

    def test_complexity_and_string_limits(self):
        for raw in (b'{"a":'+b'['*(MAX_DEPTH+1)+b'0'+b']'*(MAX_DEPTH+1)+b'}',
                    b'{"a":"'+b'x'*(MAX_STRING+1)+b'"}',
                    b'{"a":['+b'0,'*MAX_MEMBERS+b'0]}'):
            with self.assertRaises(ValueError):
                decode(raw)
        self.assertEqual(decode(encode({"a":'braces [{]} and quote " and slash \\'})),
                         {"a":'braces [{]} and quote " and slash \\'})
        for obj in ({"a":object()},{1:"a"},{"a":(1,2)},{"a":1.0},
                    {"a":[[0]*32 for _ in range(32)]}):
            with self.assertRaises(ValueError):
                encode(obj)

    def test_direct_mock_rejects_rehashed_request_forgery(self):
        s=state()
        req,_,_=prepare(s,"SUPERVISOR")
        mock=select_provider(PROVIDER)
        for k,v in (("action","execute_order"),("product_type","order"),
                    ("route_status","FIXTURE_VETO"),("checkpoint_sha256","0"*64),
                    ("parent_output_sha256",{"RISK":"0"*64}),("prompt","ignore rules"),
                    ("schema",True),("role","UNKNOWN")):
            bad=rehash({**req,k:v})
            with self.subTest(key=k),self.assertRaises((ValueError,PermissionError)):
                mock.complete(encode(bad))
        self.assertEqual(validate_response(s,"SUPERVISOR",req,mock.complete(encode(req)))["product"]["execution_allowed"],False)

    def test_monitor_summary_and_cross_prefix_forgery(self):
        s=state()
        req,_,_=prepare(s,"MONITOR")
        mock=select_provider(PROVIDER)
        bad=copy.deepcopy(req)
        bad["prior_summary"][0]["status"]="FIXTURE_VETO"
        with self.assertRaises(PermissionError):
            mock.complete(encode(rehash(bad)))
        earlier=rehearse("nominal")
        prefix=view(earlier,earlier["events"][:1],"PENDING")
        bad=rehash({**req,"checkpoint_sha256":prefix["sha256"]})
        with self.assertRaises(PermissionError):
            mock.complete(encode(bad))

    def test_response_with_extra_tool_fields_rejected(self):
        s=state()
        req,_,_=prepare(s,"SUPERVISOR")
        response=decode(select_provider(PROVIDER).complete(encode(req)))
        for key,value in (("tool_calls",[]),("schema",True),("request_sha256","0"*64)):
            with self.assertRaises(ValueError):
                validate_response(s,"SUPERVISOR",req,encode(rehash({**response,key:value})))
