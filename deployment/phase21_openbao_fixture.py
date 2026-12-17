"""Disposable OpenBao fixture: actual KV ACLs, TLS, CAS and token lifecycle.

Never accepts a remote endpoint, external credential or user-provided token.
All private values are generated in memory; raw server/audit logs are not exported.
"""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
import time
from quantedge.phase21_identity import plan, DATA, META
from quantedge.phase20_register import candidate, require
from quantedge.experiment_registry import canonical,digest
from quantedge.point_in_time_fixture import AUTHORITY

VERSION="2.7.3"
PORT=18200
LIMIT=1024*1024
def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def isolation():
    require(os.geteuid()!=0 and {name for _,name in socket.if_nameindex()}=={"lo"},"non-root loopback-only namespace required")
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.settimeout(1)
        try:s.connect(("192.0.2.1",443))
        except OSError:return
        raise ValueError("external route unexpectedly available")
def call(ctx,method,path,token=None,data=None):
    require(path.startswith("/") and not path.startswith("//"),"invalid fixture route")
    headers={"Content-Type":"application/json"}
    if token is not None:headers["X-Vault-Token"]=token
    body=None if data is None else canonical(data).encode()
    conn=http.client.HTTPSConnection("127.0.0.1",PORT,context=ctx,timeout=5)
    try:
        conn.request(method,"/v1"+path,body,headers)
        r=conn.getresponse();raw=r.read(LIMIT+1)
        require(len(raw)<=LIMIT,"response exceeds fixture limit")
        return r.status,json.loads(raw) if raw else {}
    finally:conn.close()
def qualify(binary,commit):
    candidate(commit);isolation()
    binary=Path(binary).resolve(strict=True)
    require(binary.is_file() and binary.stat().st_size<=256*1024*1024,"bounded binary required")
    version=subprocess.check_output([str(binary),"version"],timeout=10).decode()
    require(version.startswith("OpenBao v"+VERSION+" ") or version.startswith("OpenBao v"+VERSION+"("),"unexpected OpenBao version")
    p=plan(commit);rows=[];private=[]
    with TemporaryDirectory(prefix="qe21-bao-") as tmp:
        root=Path(tmp);cert=root/"tls.pem";key=root/"tls.key";audit=root/"audit.jsonl"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost",
                        "-addext","subjectAltName=IP:127.0.0.1,DNS:localhost","-keyout",str(key),"-out",str(cert)],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
        key.chmod(0o600)
        config=root/"server.hcl"
        config.write_text('disable_mlock = true\nui = false\napi_addr = "https://127.0.0.1:18200"\n'
                          'disable_clustering = true\nunsafe_allow_api_audit_creation = true\n'
                          'storage "inmem" {}\nlistener "tcp" {\n address = "127.0.0.1:18200"\n'
                          ' tls_cert_file = "'+str(cert)+'"\n tls_key_file = "'+str(key)+'"\n tls_min_version = "tls13"\n tls_disable_client_certs = false\n}\n')
        ctx=ssl.create_default_context(cafile=str(cert));ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
        ctx.check_hostname=True
        with (root/"server.log").open("wb") as log:
            proc=subprocess.Popen([str(binary),"server","-config",str(config)],stdout=log,stderr=log,
                                  env={"PATH":"/usr/bin:/bin","HOME":tmp,"LANG":"C"})
            try:
                for _ in range(100):
                    require(proc.poll() is None,"fixture server exited")
                    try:
                        status,_=call(ctx,"GET","/sys/health")
                        if status in (200,501,503):break
                    except OSError:pass
                    time.sleep(.1)
                else:raise ValueError("fixture server not ready")
                def check(name,method,path,token=None,data=None,expected=(200,204)):
                    status,obj=call(ctx,method,path,token,data)
                    require(status in expected,"unexpected status in "+name+": "+str(status))
                    rows.append({"case":name,"http_status":status})
                    return obj
                try:call(ssl.create_default_context(),"GET","/sys/health")
                except ssl.SSLCertVerificationError:rows.append({"case":"untrusted_tls_denied","http_status":None})
                else:raise ValueError("untrusted TLS accepted")
                init=check("initialize","PUT","/sys/init",data={"secret_shares":1,"secret_threshold":1})
                admin=init["root_token"];unseal=init["keys_base64"][0];private.extend([admin,unseal])
                require(check("unseal","PUT","/sys/unseal",data={"key":unseal})["sealed"] is False,"unseal failed")
                check("audit_enable","PUT","/sys/audit/qe-file",admin,{"type":"file","options":{"file_path":str(audit),"log_raw":"false"}})
                check("mount","POST","/sys/mounts/qe-provider",admin,{"type":"kv","options":{"version":"2"}})
                check("cas_required","POST","/qe-provider/config",admin,{"cas_required":True})
                for role,doc in p["acl_documents"].items():
                    check("policy_"+role,"PUT","/sys/policies/acl/qe-"+role,admin,{"policy":canonical(doc)})
                check("policy_no_access","PUT","/sys/policies/acl/qe-none",admin,{"policy":'path "*" { capabilities = ["deny"] }'})
                def issue(role,ttl=300):
                    obj=check("issue_"+role+"_"+str(ttl),"POST","/auth/token/create",admin,
                              {"policies":["qe-"+role],"no_default_policy":True,"ttl":str(ttl)+"s",
                               "explicit_max_ttl":str(ttl)+"s","renewable":False})
                    auth=obj["auth"];t=auth["client_token"];private.append(t)
                    require(auth["policies"]==["qe-"+role] and 0<auth["lease_duration"]<=ttl
                            and auth["renewable"] is False,"unexpected token grants or lifetime")
                    return t
                gateway=issue("gateway");custodian=issue("custodian");auditor=issue("auditor");none=issue("none")
                value1="fabricated-"+secrets.token_hex(24);value2="fabricated-"+secrets.token_hex(24);private.extend([value1,value2])
                def write(name,token,cas,value,expected=(200,204)):
                    return check(name,"POST","/"+DATA,token,{"options":{"cas":cas},"data":{"fixture":value}},expected)
                write("custodian_create",custodian,0,value1)
                def get_version(name,version,value):
                    data=check(name,"GET","/"+DATA,gateway)["data"]
                    require(data["data"]=={"fixture":value} and data["metadata"]["version"]==version,"secret version mismatch")
                get_version("gateway_read_v1",1,value1)
                for role,t in (("custodian",custodian),("auditor",auditor),("no_access",none)):
                    check(role+"_data_read_denied","GET","/"+DATA,t,expected=(403,))
                check("anonymous_denied","GET","/"+DATA,expected=(403,))
                require(check("auditor_metadata","GET","/"+META,auditor)["data"]["current_version"]==1,"metadata version mismatch")
                check("gateway_metadata_denied","GET","/"+META,gateway,expected=(403,))
                write("gateway_write_denied",gateway,1,value2,(403,))
                write("auditor_write_denied",auditor,1,value2,(403,))
                write("no_access_write_denied",none,1,value2,(403,))
                check("other_path_denied","GET","/qe-provider/data/other",gateway,expected=(403,))
                check("nested_path_denied","GET","/"+DATA+"/extra",gateway,expected=(403,))
                check("gateway_delete_denied","DELETE","/"+DATA,gateway,expected=(403,))
                check("custodian_destroy_denied","POST","/qe-provider/destroy/openai",custodian,{"versions":[1]},(403,))
                check("custodian_metadata_delete_denied","DELETE","/"+META,custodian,expected=(403,))
                check("token_escalation_denied","POST","/auth/token/create",gateway,{"policies":["root"]},(403,))
                write("custodian_rotate",custodian,1,value2)
                write("stale_cas_denied",custodian,1,value1,(400,))
                get_version("gateway_read_v2",2,value2)
                check("gateway_revoke","POST","/auth/token/revoke",admin,{"token":gateway})
                check("revoked_gateway_denied","GET","/"+DATA,gateway,expected=(403,))
                expiring=issue("gateway",3)
                check("short_ttl_initial_read","GET","/"+DATA,expiring)
                time.sleep(4)
                check("expired_gateway_denied","GET","/"+DATA,expiring,expected=(403,))
                # Certificate-auth enrollment is separate from root-issued bearer-token tests.
                from deployment.phase21_workload_identity import exercise
                workload=exercise(root,cert,key,ctx,admin,check,private,value2)
                check("root_revoke","POST","/auth/token/revoke-self",admin)
                check("revoked_root_denied","GET","/sys/mounts",admin,expected=(403,))
                require(audit.is_file() and 0<audit.stat().st_size<=16*LIMIT,"bounded audit required")
                raw=audit.read_bytes()
                require(all(x.encode() not in raw for x in private),"plaintext fixture material in audit")
                events=[json.loads(line) for line in raw.splitlines()]
                require(len(events)>20 and {"request","response"}<={e["type"] for e in events},"audit coverage missing")
                report={"classification":"PHASE21_OPENBAO_ISOLATED_FIXTURE_ONLY","candidate_commit":commit,
                        "plan_sha256":p["sha256"],"binary_sha256":sha(binary),"version":VERSION,
                        "cases":rows,"case_count":len(rows),"audit_event_count":len(events),
                        "audit_plaintext_fixture_material_found":False,"tls13_server_authentication":True,
                        "loopback_only_namespace":True,"actual_provider_credential_loaded":False,
                        "provider_connected":False,"workload_identity":"ISOLATED_CERT_AUTH_FIXTURE_ONLY","workload_qualification":workload,
                        "provider_side_revocation":"NOT_TESTED","independent_D7":"BLOCKED",**AUTHORITY}
                return dict(report,sha256=digest(report))
            finally:
                proc.terminate()
                try:proc.wait(timeout=10)
                except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--binary",type=Path,required=True)
    p.add_argument("--commit",required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    r=qualify(a.binary,a.commit)
    # Run separately initialized mandatory-mTLS fixture after optional listener exits.
    from deployment.phase21_transport_identity import qualify as qualify_transport
    r.pop("sha256")
    r["transport_qualification"]=qualify_transport(a.binary,a.commit)
    from deployment.phase21_admin_mfa import qualify as qualify_admin_mfa
    r["admin_mfa_qualification"]=qualify_admin_mfa(a.binary,a.commit)
    r["sha256"]=digest(r)
    with a.output.open("x") as f:f.write(canonical(r)+"\n")
    print(canonical({**{k:r[k] for k in ("classification","candidate_commit","case_count","audit_event_count","independent_D7","promotion")},
                     "transport_case_count":r["transport_qualification"]["case_count"],
                     "transport_backend_audit_event_count":r["transport_qualification"]["backend_audit_event_count"],
                     "audit_outage_case_count":r["transport_qualification"]["audit_outage_qualification"]["case_count"],
                     "certificate_lifecycle_case_count":r["transport_qualification"]["certificate_lifecycle_qualification"]["case_count"],
                     "live_rotation_case_count":r["transport_qualification"]["certificate_lifecycle_qualification"]["live_rotation_qualification"]["case_count"],
                     "admin_mfa_case_count":r["admin_mfa_qualification"]["case_count"],
                     "admin_mfa_audit_event_count":r["admin_mfa_qualification"]["audit_event_count"],
                     "secondary_audit_event_count":r["transport_qualification"]["secondary_audit_event_count"],
                     "durable_front_audit_event_count":r["transport_qualification"]["durable_front_audit_event_count"]}))
if __name__=="__main__":main()
