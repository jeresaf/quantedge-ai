"""Actual private-container client probe, with no secret output."""
import base64
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
from quantedge.experiment_registry import canonical

def require(ok,message):
    if not ok:raise AssertionError(message)

def environment(uid):
    require(os.getuid()==uid,"wrong runtime principal")
    require(set(os.listdir("/sys/class/net"))=={"lo"},"unexpected network interface")
    status=Path("/proc/self/status").read_text()
    require("NoNewPrivs:\t1" in status and "CapEff:\t0000000000000000" in status,"process security mismatch")
    require(not os.access("/app",os.W_OK),"application writable")

def call(pair,role="viewer",path="/",method="GET"):
    ctx=ssl.create_default_context(cafile="/client/ca.pem")
    ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    if pair:ctx.load_cert_chain("/client/"+pair+".pem","/client/"+pair+".key")
    password=json.loads(Path("/client/passwords.json").read_text())[role]
    token=base64.b64encode((role+":"+password).encode()).decode()
    c=http.client.HTTPSConnection("localhost",8765,context=ctx,timeout=8)
    try:
        c.connect()
        require(c.sock.version()=="TLSv1.3","unexpected TLS version")
        c.request(method,path,headers={"Authorization":"Basic "+token})
        r=c.getresponse();body=r.read()
        return r.status,body
    finally:c.close()

def main():
    environment(10002)
    require(not os.access("/server/credentials.json",os.R_OK)
            and not os.access("/server/server.key",os.R_OK)
            and not os.access("/evidence/bundle/packet.json",os.R_OK),"client can read server material")
    for pair in (None,"other"):
        try:call(pair)
        except (OSError,http.client.HTTPException):pass
        else:raise AssertionError("unapproved TLS client received HTTP response")
    status,body=call("approved")
    require(status==200 and b"Verified at startup" in body,"approved overview failed")
    require(call("approved",path="/research")[0]==403,"viewer role bypass")
    require(call("approved","auditor","/research")[0]==200,"auditor research denied")
    require(call("approved","administrator","/administration")[0]==200,"admin route denied")
    require(call("approved","administrator","/operations","POST")[0]==405,"write route exposed")
    print(canonical({"classification":"ISOLATED_PRIVATE_DASHBOARD_FIXTURE_ONLY",
                     "tls_version":"TLSv1.3","client_certificate_pin_enforced":True,
                     "anonymous_denied":True,"other_ca_valid_client_denied":True,
                     "role_checks":4,"write_denied":True,"runtime_uid":10002,
                     "network":"loopback-only","production_admission":False,"real_orders":0,
                     "economic_evaluations":0,"promotion":"BLOCKED"}))

if __name__=="__main__":main()
