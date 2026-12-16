"""Isolated dashboard TLS entrypoint. No published listener or real authority."""
import argparse
import hashlib
import hmac
import re
import socket
import sqlite3
import ssl
from pathlib import Path
from .control_centre import LocalServer,Handler,load_credentials,authenticate,ROLES
from . import operational_audit as audit
from .experiment_registry import canonical
from .control_read_models import load

def context(cert,key,ca):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    ctx.verify_mode=ssl.CERT_REQUIRED
    ctx.load_cert_chain(cert,key)
    ctx.load_verify_locations(cafile=ca)
    ctx.num_tickets=0
    return ctx

class AuditHandler(Handler):
    def reply(self,status,body=b'',kind='text/plain; charset=utf-8',challenge=False):
        try:self.server.record(getattr(self,'command',None),getattr(self,'path',None),getattr(self,'authenticated_role',None),status)
        except (OSError,ValueError,sqlite3.Error,KeyError,TypeError):
            self.server.audit_failed=True
            self.send_reply(503,b'Audit unavailable; service denied','text/plain; charset=utf-8',False)
            return
        self.send_reply(status,body,kind,challenge)
    def do_GET(self):
        if self.server.audit_failed:
            self.send_reply(503,b'Audit unavailable; service denied','text/plain; charset=utf-8',False);return
        if self.path not in ('/healthz','/readyz','/metrics'):
            try:return super().do_GET()
            except (ValueError,sqlite3.Error,KeyError,TypeError):
                self.server.audit_failed=True
                self.send_reply(503,b'Audit unavailable; service denied','text/plain; charset=utf-8',False);return
        self.authenticated_role=None
        if not self.valid_request():self.reply(403,b'Request denied');return
        if self.server.limited():self.reply(429,b'Authentication temporarily limited');return
        headers=self.headers.get_all('Authorization') or []
        role=authenticate(headers[0],self.server.credentials) if len(headers)==1 else None
        if role is None:
            if headers:self.server.failure()
            self.reply(401,b'Authentication required',challenge=True);return
        self.authenticated_role=role
        if self.path=='/metrics' and role not in ROLES[1:]:self.reply(403,b'Role denied');return
        try:
            a=self.server.audit_snapshot()
            ready=a['total']<a['capacity'] and not self.server.audit_failed
            r={'classification':'PRIVATE_FIXTURE_HEALTH_ONLY','status':'READY' if ready else 'UNAVAILABLE',
               'snapshot_status':self.server.snapshot['snapshot_status'],'production_admission':False}
            if self.path=='/metrics':r.update(audit_head=a['head'],audit_count=a['total'],audit_capacity=a['capacity'],
                                               response_counts=a['counts'],alerts=a['alerts'])
            self.reply(200 if ready else 503,(canonical(r)+'\n').encode(),'application/json; charset=utf-8')
        except (OSError,ValueError,sqlite3.Error,KeyError,TypeError):
            self.server.audit_failed=True
            self.send_reply(503,b'Audit unavailable; service denied','text/plain; charset=utf-8',False)

class PrivateServer(LocalServer):
    def __init__(self,port,credentials,snapshot,ctx,pin,audit_path,audit_config):
        if (type(pin) is not str or re.fullmatch("[0-9a-f]{64}",pin) is None
                or ctx.verify_mode!=ssl.CERT_REQUIRED
                or ctx.minimum_version!=ssl.TLSVersion.TLSv1_3
                or ctx.maximum_version!=ssl.TLSVersion.TLSv1_3):
            raise ValueError("pinned TLS 1.3 mutual authentication required")
        self.tls=ctx;self.client_pin=pin
        self.audit_path=audit_path;self.audit_config=audit_config;self.audit_failed=False
        audit.snapshot(audit_path,audit_config)
        super().__init__(port,credentials,snapshot)
        self.RequestHandlerClass=AuditHandler
    def audit_snapshot(self):
        if self.audit_failed:raise ValueError('audit fault latched')
        return audit.snapshot(self.audit_path,self.audit_config)
    def record(self,method,path,role,status):
        if self.audit_failed:raise ValueError('audit fault latched')
        audit.append(self.audit_path,self.audit_config,method,path,role,status)
    def audit_view(self):
        a=self.audit_snapshot()
        return {'retained':min(len(a['events']),256),'total':a['total'],'events':a['events'][-256:],
                'persistent':True,'head':a['head'],'alerts':a['alerts']}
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
            raw.close()
            try:self.record('TRANSPORT','TLS',None,0)
            except (OSError,ValueError,sqlite3.Error,KeyError,TypeError):self.audit_failed=True
            raise

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("credentials","bundle","research-packet","cert","key","ca","audit"):
        p.add_argument("--"+name,type=Path,required=True)
    for name in ("sha256","research-sha256","client-pin"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--port",type=int,default=8765)
    a=p.parse_args()
    credentials=load_credentials(a.credentials)
    snapshot=load(a.bundle,a.sha256,a.research_packet,a.research_sha256)
    config=audit.identity(a.sha256,a.research_sha256,a.client_pin)
    with PrivateServer(a.port,credentials,snapshot,context(a.cert,a.key,a.ca),a.client_pin,a.audit,config) as server:
        print("PRIVATE_DASHBOARD_READY",flush=True)
        try:server.serve_forever()
        except KeyboardInterrupt:pass

if __name__=="__main__":main()
