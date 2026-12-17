"""Automated, offline certificate and synthetic lease renewal fixture.

Real OpenSSL issuance, chain and signed CRL validation at an injected fixture
clock. No OpenBao connection, mTLS listener, provider credential or real spend.
A durable locked state precedes changes; interrupted rotation never falls back.
"""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

from deployment import phase21b_boundary as b

ROLES={"gateway":7200,"custodian":10800,"auditor":14400}
RENEW_BEFORE=1800
CRL_TTL=1800
CRL_REFRESH_BEFORE=900
FAILURES=("after_lock","after_issue","after_revocation","before_commit")
ENV={"PATH":"/usr/bin:/bin","LANG":"C","OPENSSL_CONF":"/dev/null"}

def require(ok,msg): b.require(ok,msg)

def openssl(*args,check=True):
    return subprocess.run(["openssl",*map(str,args)],env=ENV,capture_output=True,
                          check=check,timeout=20)

def stamp(epoch):
    require(type(epoch) is int and epoch>=0,"integer fixture clock required")
    return datetime.fromtimestamp(epoch,timezone.utc).strftime("%Y%m%d%H%M%SZ")

def atomic(path,raw):
    fd,name=tempfile.mkstemp(prefix=".state-",dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(name,path)
        d=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(d)
        finally:os.close(d)
    finally:
        if os.path.exists(name):os.unlink(name)

def pin(cert):
    return b.sha(openssl("x509","-in",cert,"-outform","DER").stdout)

def digest_lease(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()

class Controller:
    def __init__(self,root):
        self.root=Path(root)
        require(self.root.is_dir() and not self.root.is_symlink(),"private fixture directory required")
        require(self.root.stat().st_uid==os.geteuid() and self.root.stat().st_mode&0o077==0,
                "fixture directory not private")
        self.state=self.root/"state.json"
        self.config=self.root/"issuer.cnf"

    @classmethod
    def create(cls,root,now):
        stamp(now)
        root=Path(root);root.mkdir(mode=0o700)
        self=cls(root)
        (root/"issued").mkdir(mode=0o700)
        for name,value in (("index.txt",""),("serial","1000\n"),("crlnumber","1000\n"),("index.txt.attr","unique_subject = no\n")):
            (root/name).write_text(value)
        (root/"lock").touch(mode=0o600)
        # The path is fixture-owned; reject characters that can inject config.
        require(all(c.isalnum() or c in "/-_. " for c in str(root.resolve())),"unsafe fixture path")
        openssl("req","-new","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-nodes",
                "-subj","/CN=QuantEdge Disposable Renewal CA","-days","3",
                "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign",
                "-keyout",root/"ca.key","-out",root/"ca.pem")
        (root/"ca.key").chmod(0o600)
        # The real CA notBefore is the issuance time. Anchor the injected
        # clock at or after creation so crossing a second cannot invalidate it.
        now=max(now,int(time.time()))
        self.config.write_text(
            "[ca]\ndefault_ca=fixture\n[fixture]\n"
            f"database={root.resolve()}/index.txt\nnew_certs_dir={root.resolve()}/issued\n"
            f"serial={root.resolve()}/serial\ncrlnumber={root.resolve()}/crlnumber\n"
            f"certificate={root.resolve()}/ca.pem\nprivate_key={root.resolve()}/ca.key\n"
            "default_md=sha256\ndefault_days=1\ndefault_crl_days=1\nunique_subject=no\n"
            "policy=fixture_policy\nx509_extensions=client_ext\n[fixture_policy]\ncommonName=supplied\n"
            "[client_ext]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=clientAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
        self.config.chmod(0o600)
        with self.lock():
            # Persist a locked marker before any active data is issued.
            self.write({"mode":"LOCKED","generation":0,"last_tick":now,"active":{},"crl":None})
            active={role:self.issue(role,1,now) for role in ROLES}
            crl=self.crl(1,now)
            require(all(self.valid(x,crl,now) for x in active.values()),"initial certificate validation failed")
            self.write({"mode":"ACTIVE","generation":1,"last_tick":now,"active":active,"crl":crl})
        return self

    @contextmanager
    def lock(self,shared=False):
        with (self.root/"lock").open("rb") as f:
            fcntl.flock(f,fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
            yield

    def read(self):
        data=json.loads(self.state.read_bytes())
        require(data.get("sha256")==b.sha(b.canonical({k:v for k,v in data.items() if k!="sha256"})),"state seal mismatch")
        return {k:v for k,v in data.items() if k!="sha256"}

    def write(self,state):
        atomic(self.state,b.encoded(b.seal(state)))

    def issue(self,role,generation,now):
        require(role in ROLES and type(generation) is int and generation>0,"invalid fixture role")
        name=f"{role}-{generation}"
        key=self.root/(name+".key");cert=self.root/(name+".pem");csr=self.root/(name+".csr")
        require(not any(p.exists() for p in (key,cert,csr)),"generation already exists")
        openssl("req","-new","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256","-nodes",
                "-subj","/CN="+role,"-keyout",key,"-out",csr)
        key.chmod(0o600)
        expires=now+ROLES[role]
        openssl("ca","-batch","-notext","-config",self.config,"-in",csr,"-out",cert,
                "-startdate",stamp(now-1),"-enddate",stamp(expires))
        require(openssl("x509","-in",cert,"-pubkey","-noout").stdout==
                openssl("pkey","-in",key,"-pubout").stdout,"leaf/private key mismatch")
        token=secrets.token_urlsafe(32)
        lease=self.root/(name+".lease")
        fd=os.open(lease,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w") as f:f.write(token)
        return {"name":name,"pin":pin(cert),"expires":expires,"lease_digest":digest_lease(token)}

    def crl(self,generation,now):
        name=f"crl-{generation}.pem";path=self.root/name
        require(not path.exists(),"CRL generation already exists")
        expires=now+CRL_TTL
        openssl("ca","-batch","-config",self.config,"-gencrl","-out",path,
                "-crl_lastupdate",stamp(now-1),"-crl_nextupdate",stamp(expires))
        openssl("crl","-in",path,"-CAfile",self.root/"ca.pem","-verify","-noout")
        return {"name":name,"sha256":b.sha(path.read_bytes()),"expires":expires}

    def valid(self,leaf,crl,now):
        path=self.root/crl["name"];cert=self.root/(leaf["name"]+".pem")
        return (now<crl["expires"] and now<leaf["expires"] and
                b.sha(path.read_bytes())==crl["sha256"] and pin(cert)==leaf["pin"] and
                self.verify_cert(cert,path,now))

    def verify_result(self,cert,crl,now):
        return openssl("verify","-attime",str(now),"-purpose","sslclient","-CAfile",self.root/"ca.pem",
                       "-CRLfile",crl,"-crl_check",cert,check=False)

    def verify_cert(self,cert,crl,now):
        return self.verify_result(cert,crl,now).returncode==0

    def admit(self,role,cert,lease,now):
        # Offline certificate + synthetic lease check, not proof of possession
        # or a service authenticator. No token values returned in evidence.
        try:
            stamp(now)
            with self.lock(shared=True):
                state=self.read()
                if state["mode"]!="ACTIVE" or now<state["last_tick"] or role not in ROLES:return False
                leaf=state["active"][role]
                return (hmac.compare_digest(pin(cert),leaf["pin"]) and
                        hmac.compare_digest(digest_lease(lease),leaf["lease_digest"]) and
                        self.valid(leaf,state["crl"],now))
        except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError):
            return False

    def credentials(self,role):
        # Fixture test helper only; private temporary material never exported.
        with self.lock(shared=True):
            state=self.read();require(state["mode"]=="ACTIVE","fixture locked")
            leaf=state["active"][role];name=leaf["name"]
            return self.root/(name+".pem"),(self.root/(name+".lease")).read_text()

    def tick(self,now,fail=None):
        stamp(now);require(fail is None or fail in FAILURES,"unknown injected failure")
        with self.lock():
            state=self.read()
            require(state["mode"]=="ACTIVE","locked state requires independent recovery; no fallback")
            require(now>=state["last_tick"],"fixture clock rollback denied")
            due=[r for r,x in state["active"].items() if x["expires"]-now<=RENEW_BEFORE]
            crl_due=state["crl"]["expires"]-now<=CRL_REFRESH_BEFORE
            if not due and not crl_due:
                require(all(self.valid(x,state["crl"],now) for x in state["active"].values()),"invalid active certificate")
                state["last_tick"]=now;self.write(state)
                return {"rotated":[],"crl_refreshed":False,"generation":state["generation"]}
            generation=state["generation"]+1
            # Lock before any issuance, revocation or CRL update. A process
            # interruption leaves a durable fail-closed marker.
            self.write(dict(state,mode="LOCKED",last_tick=now))
            def fault(stage):
                if fail==stage:raise RuntimeError("injected fixture interruption: "+stage)
            fault("after_lock")
            replacement={r:self.issue(r,generation,now) for r in due}
            fault("after_issue")
            for role in due:
                old=self.root/(state["active"][role]["name"]+".pem")
                openssl("ca","-batch","-config",self.config,"-revoke",old,"-crl_reason","superseded")
            fault("after_revocation")
            crl=self.crl(generation,now)
            active=dict(state["active"],**replacement)
            require(all(self.valid(x,crl,now) for x in active.values()),"replacement or unaffected certificate invalid")
            for role in due:
                old=self.root/(state["active"][role]["name"]+".pem")
                require(not self.verify_cert(old,self.root/crl["name"],now),"old certificate survives signed CRL")
                require(active[role]["pin"]!=state["active"][role]["pin"] and
                        active[role]["lease_digest"]!=state["active"][role]["lease_digest"],"credential reused")
            fault("before_commit")
            self.write({"mode":"ACTIVE","generation":generation,"last_tick":now,"active":active,"crl":crl})
            return {"rotated":due,"crl_refreshed":True,"generation":generation}

def qualify(commit):
    b.candidate(commit);now=int(time.time());cases=[]
    def check(name,condition):
        require(condition,"qualification failed: "+name);cases.append(name)
    with tempfile.TemporaryDirectory(prefix="qe21b-renewal-") as td:
        c=Controller.create(Path(td)/"primary",now)
        old,lease=c.credentials("gateway");auditor,al=c.credentials("auditor")
        initial=c.read();now=initial["last_tick"]
        check("initial_pinned_certificate_and_lease_allowed",c.admit("gateway",old,lease,now))
        check("wrong_lease_denied",not c.admit("gateway",old,al,now))
        check("wrong_role_denied",not c.admit("auditor",old,lease,now))
        check("before_threshold_no_credential_rotation",c.tick(now+60)["generation"]==1)
        check("clock_rollback_denied",not c.admit("gateway",old,lease,now))
        check("scheduled_crl_refresh_no_leaf_rotation",c.tick(now+900)=={"rotated":[],"crl_refreshed":True,"generation":2})
        check("unaffected_gateway_still_admitted",c.admit("gateway",old,lease,now+900))
        stale=c.verify_result(old,c.root/initial["crl"]["name"],now+1801)
        check("actual_stale_crl_denied",stale.returncode!=0 and b"error 12 " in stale.stderr)
        check("stale_current_crl_fail_closed",not c.admit("gateway",old,lease,now+2701))
        rotation=c.tick(now+5401)
        check("automatic_due_role_rotation",rotation=={"rotated":["gateway"],"crl_refreshed":True,"generation":3})
        new,nl=c.credentials("gateway")
        check("replacement_pinned_certificate_and_lease_allowed",c.admit("gateway",new,nl,now+5401))
        revoked=c.verify_result(old,c.root/c.read()["crl"]["name"],now+5401)
        check("retired_certificate_denied_by_signed_crl",revoked.returncode!=0 and b"error 23 " in revoked.stderr)
        check("retired_lease_with_new_leaf_denied",not c.admit("gateway",new,lease,now+5401))
        check("retired_certificate_with_new_lease_denied",not c.admit("gateway",old,nl,now+5401))
        check("unrelated_role_survives_rotation",c.admit("auditor",auditor,al,now+5401))
        check("repeat_tick_idempotent",c.tick(now+5401)=={"rotated":[],"crl_refreshed":False,"generation":3})
        unregistered=c.root/(c.issue("gateway",99,now+5401)["name"]+".pem")
        check("same_cn_unenrolled_leaf_has_valid_chain",c.verify_cert(unregistered,c.root/c.read()["crl"]["name"],now+5401))
        check("same_cn_unenrolled_leaf_denied",not c.admit("gateway",unregistered,nl,now+5401))
        current_crl=c.root/c.read()["crl"]["name"];raw=current_crl.read_bytes()
        current_crl.write_bytes(raw+b"tampered")
        check("tampered_crl_bytes_denied",not c.admit("gateway",new,nl,now+5401))
        current_crl.write_bytes(raw)
        future=c.crl(100,now+12602)
        expired=c.verify_result(new,c.root/future["name"],now+12602)
        check("actual_expired_leaf_denied_with_fresh_crl",expired.returncode!=0 and b"error 10 " in expired.stderr)
        check("expired_leaf_denied_at_future_clock",not c.admit("gateway",new,nl,now+12602))
        for stage in FAILURES:
            w=Controller.create(Path(td)/stage,int(time.time()));cert,tok=w.credentials("gateway");other,other_token=w.credentials("auditor")
            fault_now=w.read()["last_tick"]+5401
            try:w.tick(fault_now,fail=stage)
            except RuntimeError:pass
            else:raise ValueError("fault injection did not interrupt")
            reopened=Controller(w.root)
            check(stage+"_durable_locked",reopened.read()["mode"]=="LOCKED")
            check(stage+"_old_admission_denied",not reopened.admit("gateway",cert,tok,fault_now))
            check(stage+"_unaffected_role_fail_closed",not reopened.admit("auditor",other,other_token,fault_now))
            try:reopened.tick(fault_now+1)
            except ValueError:pass
            else:raise ValueError("locked scheduler resumed")
            check(stage+"_automatic_fallback_denied",True)
    return b.seal({"classification":"PHASE21B_AUTOMATED_OFFLINE_RENEWAL_FIXTURE_ONLY","candidate_commit":commit,
        "case_count":len(cases),"cases":cases,"actual_openssl_issuance":True,"signed_crl_validation":True,
        "fixture_clock_injected":True,"synthetic_lease_only":True,"persistent_scheduler_deployed":False,
        "actual_openbao_bearer_rotation":False,"provider_side_revocation":"NOT_TESTED",
        "distinct_uid_reload":"NOT_TESTED","production_CA_custody":"NOT_ESTABLISHED",**b.AUTHORITY})

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--commit",required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();require(not a.output.exists(),"fresh output required")
    r=qualify(a.commit);b.write_new(a.output,b.encoded(r));print(b.canonical(r).decode())

if __name__=="__main__":main()
