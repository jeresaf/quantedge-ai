"""Isolated dashboard TLS entrypoint. No published listener or real authority."""
import argparse
import hashlib
import hmac
import re
import socket
import ssl
from pathlib import Path
from .control_centre import LocalServer,load_credentials
from .control_read_models import load

def context(cert,key,ca):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    ctx.verify_mode=ssl.CERT_REQUIRED
    ctx.load_cert_chain(cert,key)
    ctx.load_verify_locations(cafile=ca)
    ctx.num_tickets=0
    return ctx

class PrivateServer(LocalServer):
    def __init__(self,port,credentials,snapshot,ctx,pin):
        if (type(pin) is not str or re.fullmatch("[0-9a-f]{64}",pin) is None
                or ctx.verify_mode!=ssl.CERT_REQUIRED
                or ctx.minimum_version!=ssl.TLSVersion.TLSv1_3
                or ctx.maximum_version!=ssl.TLSVersion.TLSv1_3):
            raise ValueError("pinned TLS 1.3 mutual authentication required")
        self.tls=ctx;self.client_pin=pin
        super().__init__(port,credentials,snapshot)
    def get_request(self):
        raw,address=super().get_request()
        try:
            conn=self.tls.wrap_socket(raw,server_side=True)
            try:
                cert=conn.getpeercert(binary_form=True)
                if not cert or not hmac.compare_digest(hashlib.sha256(cert).hexdigest(),self.client_pin):
                    raise PermissionError("client certificate not pinned")
            except BaseException:
                conn.close();raise
            return conn,address
        except BaseException:
            raw.close();raise

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("credentials","bundle","research-packet","cert","key","ca"):
        p.add_argument("--"+name,type=Path,required=True)
    for name in ("sha256","research-sha256","client-pin"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--port",type=int,default=8765)
    a=p.parse_args()
    credentials=load_credentials(a.credentials)
    snapshot=load(a.bundle,a.sha256,a.research_packet,a.research_sha256)
    with PrivateServer(a.port,credentials,snapshot,context(a.cert,a.key,a.ca),a.client_pin) as server:
        print("PRIVATE_DASHBOARD_READY",flush=True)
        try:server.serve_forever()
        except KeyboardInterrupt:pass

if __name__=="__main__":main()
