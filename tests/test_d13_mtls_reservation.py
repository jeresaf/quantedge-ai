import socket
import ssl
import unittest
from unittest.mock import Mock,patch
from deployment.d13_mtls_reservation import authorized,receive,serve,serve_requests,exchange
import hashlib

class MTLSBoundaryTests(unittest.TestCase):
    def test_pin_not_caller_identity(self):
        c=Mock();c.getpeercert.return_value=b"fixture certificate"
        pin=hashlib.sha256(b"fixture certificate").hexdigest()
        self.assertTrue(authorized(c,pin))
        self.assertFalse(authorized(c,"0"*64))
        c.getpeercert.return_value=None
        self.assertFalse(authorized(c,pin))
        with self.assertRaises(ValueError):authorized(c,"bad")

    def test_bounded_newline_frame(self):
        a,b=socket.socketpair()
        with a,b:
            b.sendall(b'{"fixture":true}\n')
            self.assertEqual(receive(a),b'{"fixture":true}')
            b.sendall(b"x"*513+b"\n")
            with self.assertRaises(ValueError):receive(a)

    def test_non_loopback_listener_denied(self):
        listener=Mock();listener.family=socket.AF_INET
        listener.getsockname.return_value=("0.0.0.0",1234)
        with self.assertRaises(PermissionError):serve(listener,Mock(),None,"a"*64,1)

    def test_unknown_hostname_denied_before_connect(self):
        with self.assertRaises(ValueError):exchange(1234,Mock(),b"fixture","example.org")

    @patch("deployment.d13_mtls_reservation.check_storage")
    def test_invalid_listener_never_touches_storage_or_dispatch(self,storage):
        listener=Mock();listener.family=socket.AF_INET
        listener.getsockname.return_value=("0.0.0.0",1234)
        dispatch=Mock()
        with self.assertRaises(PermissionError):
            serve(listener,Mock(),None,"a"*64,1)
        with self.assertRaises(PermissionError):
            serve_requests(listener,Mock(),"a"*64,1,dispatch)
        storage.assert_not_called()
        dispatch.assert_not_called()
        listener.accept.assert_not_called()

    @patch("deployment.d13_mtls_reservation.check_storage")
    @patch("deployment.d13_mtls_reservation.serve_requests")
    def test_valid_listener_still_requires_storage_validation(self,requests,storage):
        listener=Mock();listener.family=socket.AF_INET
        listener.getsockname.return_value=("127.0.0.1",1234)
        ctx=Mock();ctx.verify_mode=ssl.CERT_REQUIRED
        ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
        storage.side_effect=PermissionError("private ledger required")
        with self.assertRaises(PermissionError):
            serve(listener,ctx,None,"a"*64,1)
        storage.assert_called_once_with(None)
        requests.assert_not_called()
