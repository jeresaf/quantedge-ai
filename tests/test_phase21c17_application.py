"""Local managed-policy and mount readiness contracts; hosted proves real transport."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,mock
from deployment import phase21b_boundary as b
from deployment import phase21c13_authority as a
from deployment import phase21c16_network as x
from deployment import phase21c7_recovery as c7
from quantedge import provider_integration as p
from quantedge.provider_adapter import configuration
from quantedge.intelligence_providers import encode

class ManagedNetwork(TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        self.c={"run":"ab"*16};self.f={"floor":"fixed"};self.t={"scope":x.HOSTED,"network":"fixed"}
        self.scope=p.network_scope(self.c,self.f,self.t,"source")
        self.pin=self.scope["network_pin"]
        self.cfg=configuration();self.raw=encode(self.cfg);self.policy=p.policy(managed=True,network=True)
        self.path=self.root/"network.db";p.create(self.path,managed=self.scope)
    def invoke(self,**kw):
        args=dict(root=self.root,role="source",epoch=1,version=1,network_pin=self.pin);args.update(kw)
        return p.invoke_managed(self.path,self.policy["sha256"],self.raw,self.cfg["sha256"],0,**args)
    def test_policy_separation_exact(self):
        self.assertEqual(self.policy["authority_dispatch"],"C17_REQUIRED")
        self.assertNotEqual(p.policy(managed=True)["sha256"],self.policy["sha256"])
        with self.assertRaises(ValueError):p.policy(network=True)
        with self.assertRaises(ValueError):p.policy("invalid",managed=True,network=True)
    def test_legacy_bypass_denied_no_mutation(self):
        old=p.snapshot(self.path,self.policy["sha256"])
        with mock.patch.object(p,"execute") as worker:
            with self.assertRaises(PermissionError):
                p.invoke(self.path,self.policy["sha256"],self.raw,self.cfg["sha256"],0)
            worker.assert_not_called()
        self.assertEqual(old,p.snapshot(self.path,self.policy["sha256"]))
    def test_network_pin_and_preflight_are_required(self):
        old=p.snapshot(self.path,self.policy["sha256"])
        with mock.patch.object(x,"materials",side_effect=ValueError("wrong pin")) as materials, mock.patch.object(a,"request") as request, mock.patch.object(p,"execute") as worker:
            with self.assertRaises(PermissionError):self.invoke(network_pin="a"*64)
            materials.assert_called_once_with(self.root,"a"*64);request.assert_not_called();worker.assert_not_called()
        with mock.patch.object(x,"materials",return_value=(self.root,self.c,{},self.f,self.t)), mock.patch.object(x,"preflight",side_effect=ValueError("wrong node")) as preflight,mock.patch.object(a,"request") as request:
            with self.assertRaises(PermissionError):self.invoke()
            preflight.assert_called_once_with(self.c,self.t,"source",None);request.assert_not_called()
        self.assertEqual(old,p.snapshot(self.path,self.policy["sha256"]))
    def test_scope_mismatch_denies_before_request(self):
        old=p.snapshot(self.path,self.policy["sha256"])
        with mock.patch.object(p,"managed_materials",return_value=(self.root,self.c,dict(self.scope,network_pin="a"*64))),mock.patch.object(a,"request") as request:
            with self.assertRaises(PermissionError):self.invoke()
            request.assert_not_called()
        self.assertEqual(old,p.snapshot(self.path,self.policy["sha256"]))
    def test_ambiguous_transport_no_worker_or_local_reservation(self):
        old=p.snapshot(self.path,self.policy["sha256"])
        with mock.patch.object(p,"managed_materials",return_value=(self.root,self.c,self.scope)),mock.patch.object(a,"request",side_effect=OSError("partition")) as request,mock.patch.object(p,"execute") as worker:
            with self.assertRaises(PermissionError):self.invoke()
            request.assert_called_once();worker.assert_not_called()
        self.assertEqual(old,p.snapshot(self.path,self.policy["sha256"]))
    def test_global_marker_independent_role_and_epoch(self):
        first=p.managed_request(self.scope,self.policy["sha256"],0,1,1)
        second=p.managed_request(dict(self.scope,role="destination"),self.policy["sha256"],0,3,2)
        self.assertEqual(first["value"],second["value"])
        self.assertNotEqual(first["nonce"],second["nonce"])
        other=p.managed_request(dict(self.scope,network_pin="a"*64),self.policy["sha256"],0,3,2)
        self.assertNotEqual(first["value"],other["value"])
    def test_owner_scope_distinct_no_attestation_bypass(self):
        owner=dict(self.t,scope=x.OWNER)
        with mock.patch.object(x,"materials",return_value=(self.root,self.c,{},self.f,owner)),mock.patch.object(x,"preflight",side_effect=ValueError("owner isolation required")) as preflight:
            with self.assertRaises(PermissionError):p.managed_scope(self.root,"source",network_pin="a"*64)
            preflight.assert_called_once_with(self.c,owner,"source",None)

class KVReadiness(TestCase):
    def test_transient_config_until_ready_then_single_post(self):
        call=mock.Mock(side_effect=[(400,{}),(404,{}),(200,{"data":{"cas_required":False}}),(204,{}),
                                    (200,{"data":{"cas_required":True}})])
        sleep=mock.Mock();c7.configure_fixture_kv(call,sleep=sleep)
        self.assertEqual(call.call_args_list,[mock.call("GET","/qe-provider/config",None)]*3+
                         [mock.call("POST","/qe-provider/config",{"cas_required":True}),mock.call("GET","/qe-provider/config",None)])
        self.assertEqual(sleep.call_count,2)
    def test_exhausted_readiness_never_writes(self):
        call=mock.Mock(return_value=(400,{}))
        with self.assertRaises(ValueError):c7.configure_fixture_kv(call,attempts=3,sleep=lambda _:None)
        self.assertEqual(call.call_args_list,[mock.call("GET","/qe-provider/config",None)]*3)
    def test_unexpected_status_fails_closed(self):
        for status in (403,429,500,503):
            call=mock.Mock(return_value=(status,{}))
            with self.assertRaises(ValueError):c7.configure_fixture_kv(call,sleep=lambda _:None)
            call.assert_called_once_with("GET","/qe-provider/config",None)
    def test_config_write_never_retried(self):
        call=mock.Mock(side_effect=[(200,{"data":{"cas_required":False}}),(400,{})])
        with self.assertRaises(ValueError):c7.configure_fixture_kv(call,sleep=lambda _:None)
        self.assertEqual(call.call_count,2)
    def test_readback_must_be_true_not_integer(self):
        for value in (False,1,None):
            call=mock.Mock(side_effect=[(200,{"data":{"cas_required":False}}),(204,{}),(200,{"data":{"cas_required":value}})])
            with self.assertRaises(ValueError):c7.configure_fixture_kv(call,sleep=lambda _:None)
            self.assertEqual(call.call_count,3)
