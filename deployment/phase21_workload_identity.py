"""Certificate-auth workload enrollment on the isolated OpenBao fixture.

This exercises the actual cert auth backend, not caller-supplied role strings.
All keys are disposable, generated in a private fixture directory. No provider
calls and no production certificate issuer or revocation infrastructure.
"""
import ssl
import subprocess
from quantedge.phase20_register import require
from quantedge.phase21_identity import DATA,META
from deployment.phase21_openbao_fixture import call

def openssl(*args):
    subprocess.run(["openssl",*map(str,args)],check=True,timeout=30,
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def issue_client(root,ca,key,name):
    cert=root/(name+".pem");private=root/(name+".key");csr=root/(name+".csr")
    ext=root/(name+".ext");ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")
    openssl("req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+name,"-keyout",private,"-out",csr)
    private.chmod(0o600)
    openssl("x509","-req","-in",csr,"-CA",ca,"-CAkey",key,"-set_serial",str({"gateway":1,"custodian":2,"auditor":3,"unregistered":4}[name]),
            "-days","1","-sha256","-extfile",ext,"-out",cert)
    return cert,private

def exercise(root,server_cert,server_key,server_ctx,admin,check,private,value):
    # Caller supplies an already isolated, TLS-authenticated fixture. A
    # dedicated workload CA (not the server key) signs all four test leaves.
    ca=root/"workload-ca.pem";key=root/"workload-ca.key"
    openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=qe21-fixture-workload-ca",
            "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",key,"-out",ca)
    key.chmod(0o600)
    check("cert_auth_enable","POST","/sys/auth/cert",admin,{"type":"cert"})
    contexts={}
    for role in ("gateway","custodian","auditor","unregistered"):
        cert,secret=issue_client(root,ca,key,role)
        ctx=ssl.create_default_context(cafile=str(server_cert));ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(str(cert),str(secret))
        contexts[role]=ctx
        if role=="unregistered":continue
        # Exact leaf pin, not a general CA trust grant. CN constraint is defense in depth.
        check("cert_enroll_"+role,"POST","/auth/cert/certs/qe-"+role,admin,
              {"certificate":cert.read_text(),"allowed_common_names":[role],
               "token_policies":["qe-"+role],"token_no_default_policy":True,
               "token_ttl":"300s","token_max_ttl":"300s","token_explicit_max_ttl":"300s",
               "token_type":"service","token_bound_cidrs":["127.0.0.1/32"]})
    rows=[]
    def attempt(name,ctx,method,path,token=None,data=None,expected=(200,204)):
        status,obj=call(ctx,method,path,token,data)
        require(status in expected,"unexpected workload status in "+name+": "+str(status))
        rows.append({"case":name,"http_status":status})
        return obj
    tokens={}
    for role in ("gateway","custodian","auditor"):
        auth=attempt("certificate_login_"+role,contexts[role],"POST","/auth/cert/login",data={"name":"qe-"+role})["auth"]
        token=auth["client_token"];private.append(token)
        require(auth["policies"]==["qe-"+role] and 0<auth["lease_duration"]<=300,"certificate auth token grants mismatch")
        tokens[role]=token
    attempt("no_certificate_denied",server_ctx,"POST","/auth/cert/login",data={"name":"qe-gateway"},expected=(400,403))
    attempt("unregistered_same_ca_denied",contexts["unregistered"],"POST","/auth/cert/login",data={"name":"qe-gateway"},expected=(400,403))
    attempt("auditor_impersonates_gateway_denied",contexts["auditor"],"POST","/auth/cert/login",data={"name":"qe-gateway"},expected=(400,403))
    require(attempt("certificate_gateway_read",contexts["gateway"],"GET","/"+DATA,tokens["gateway"])["data"]["data"]=={"fixture":value},"workload secret mismatch")
    attempt("certificate_custodian_read_denied",contexts["custodian"],"GET","/"+DATA,tokens["custodian"],expected=(403,))
    attempt("certificate_auditor_read_denied",contexts["auditor"],"GET","/"+DATA,tokens["auditor"],expected=(403,))
    require(attempt("certificate_auditor_metadata",contexts["auditor"],"GET","/"+META,tokens["auditor"])["data"]["current_version"]==2,"workload metadata mismatch")
    attempt("certificate_gateway_other_path_denied",contexts["gateway"],"GET","/qe-provider/data/other",tokens["gateway"],expected=(403,))
    attempt("certificate_gateway_escalation_denied",contexts["gateway"],"POST","/auth/token/create",tokens["gateway"],{"policies":["root"]},(403,))
    # Explicitly record bearer semantics: enrollment does not bind subsequent
    # requests to a client certificate. This is a production blocker, not a pass.
    attempt("bearer_token_without_client_cert_observed",server_ctx,"GET","/"+DATA,tokens["gateway"])
    check("certificate_role_remove","DELETE","/auth/cert/certs/qe-gateway",admin)
    attempt("removed_certificate_role_login_denied",contexts["gateway"],"POST","/auth/cert/login",data={"name":"qe-gateway"},expected=(400,403))
    # Role removal is not token revocation; explicitly revoke the issued token.
    check("certificate_token_revoke","POST","/auth/token/revoke",admin,{"token":tokens["gateway"]})
    attempt("certificate_token_revoked_denied",contexts["gateway"],"GET","/"+DATA,tokens["gateway"],expected=(403,))
    for role in ("auditor","custodian"):
        check("certificate_token_revoke_"+role,"POST","/auth/token/revoke",admin,{"token":tokens[role]})
    return {"classification":"ISOLATED_CERTIFICATE_AUTH_ONLY","cases":rows,"case_count":len(rows),
            "leaf_pinned_enrollment":True,"unregistered_same_ca_denied":True,
            "bearer_token_reusable_without_client_certificate":True,
            "mandatory_transport_mtls":"NOT_ESTABLISHED",
            "production_identity":"NOT_ESTABLISHED","provider_side_revocation":"NOT_TESTED"}
