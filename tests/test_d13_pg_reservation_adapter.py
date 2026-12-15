import subprocess
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from deployment.d13_pg_reservation_adapter import Authority
from deployment.d13_local_broker import request
from quantedge.experiment_registry import canonical

class PGReservationAdapterTests(unittest.TestCase):
    def setUp(self):
        self.a=Authority(5432,"qe_broker_a",1,"a"*64)
        self.raw=canonical(request("fixture-a")).encode()
    @patch("deployment.d13_pg_reservation_adapter.subprocess.run")
    def test_fixed_scope_before_database(self,run):
        with self.assertRaises(PermissionError):
            self.a.dispatch(canonical(dict(request("fixture-a"),epoch=2)).encode())
        run.assert_not_called()
    @patch("deployment.d13_pg_reservation_adapter.subprocess.run")
    def test_only_explicit_success_and_denial(self,run):
        for code,out,err,want in (
            (0,"RESERVED_FIXTURE_ONLY\n","","RESERVED_FIXTURE_ONLY"),
            (3,"","ERROR:  42501: reservation denied","DENIED"),
            (2,"","connection failed","UNCERTAIN_NO_RETRY"),
            (0,"unexpected","","UNCERTAIN_NO_RETRY")):
            run.return_value=SimpleNamespace(returncode=code,stdout=out,stderr=err)
            self.assertEqual(self.a.dispatch(self.raw)["status"],want)
        self.assertEqual(run.call_count,4)
        self.assertNotIn("a"*64,str(run.call_args.args))
    @patch("deployment.d13_pg_reservation_adapter.subprocess.run",side_effect=subprocess.TimeoutExpired("psql",5))
    def test_timeout_no_retry(self,run):
        self.assertEqual(self.a.dispatch(self.raw)["status"],"UNCERTAIN_NO_RETRY")
        run.assert_called_once()
    def test_invalid_principal(self):
        with self.assertRaises(ValueError):Authority(5432,"postgres",1,"a"*64)
