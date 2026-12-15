import os
import socket
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from deployment.d13_local_broker import dispatch,request,peer_uid,check_storage,POLICY
from quantedge import provider_monetary as money
from quantedge.experiment_registry import canonical

class LocalBrokerTests(unittest.TestCase):
    def test_request_scope_and_no_mutation(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"money.db"
            money.create(p,"race")
            check_storage(p)
            initial=money.snapshot(p,POLICY["sha256"])
            for bad in (dict(request("fixture-a"),operation="resolve_secret"),
                        dict(request("fixture-a"),policy_sha256="0"*64),
                        dict(request("fixture-a"),uid=0)):
                with self.assertRaises(PermissionError):dispatch(canonical(bad).encode(),p)
            self.assertEqual(money.snapshot(p,POLICY["sha256"]),initial)
            self.assertEqual(dispatch(canonical(request("fixture-a")).encode(),p)["status"],"RESERVED_FIXTURE_ONLY")
            with self.assertRaises(PermissionError):dispatch(canonical(request("fixture-a")).encode(),p)

    def test_kernel_peer_uid(self):
        if not hasattr(socket,"SO_PEERCRED"):
            self.skipTest("Linux kernel required")
        a,b=socket.socketpair()
        with a,b:
            self.assertEqual(peer_uid(a),os.geteuid())

    def test_no_missing_or_public_ledger(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"money.db"
            with self.assertRaises(PermissionError):check_storage(p)
            money.create(p,"race")
            p.chmod(0o644)
            with self.assertRaises(PermissionError):check_storage(p)
