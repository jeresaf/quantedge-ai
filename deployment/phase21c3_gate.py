"""Durable fail-closed credential cutover journal for disposable fixtures.

State contains only hashes and bounded validity times. The trusted local
controller must corroborate actual CA and backend effects before advancing
the journal; this is not an independent approval or a production issuer.
"""
import argparse
from contextlib import contextmanager, ExitStack
import fcntl
import json
import os
from pathlib import Path
import re
import time

from deployment import phase21b_boundary as b
from deployment.phase21b_renewal import atomic

KEYS=("front_pin","backend_pin","token_digest","crl_digest")
DEADLINES=("cert_expires","crl_expires","token_expires")
PHASES=("ACTIVE","LOCKED","ISSUED","REVOKED","VALIDATED")
LIMIT=16*1024

def require(ok,msg):b.require(ok,msg)

def pin(value):return type(value) is str and re.fullmatch(r"[0-9a-f]{64}",value) is not None

def integer(value):return type(value) is int and 0<=value<=10**12

def clock():return int(time.time())

def binding(data):
    require(type(data) is dict and set(data)==set(KEYS+DEADLINES),"invalid binding inventory")
    require(all(pin(data[k]) for k in KEYS) and all(integer(data[k]) for k in DEADLINES),"invalid binding")
    return dict(data)

def planned(data):
    require(type(data) is dict and set(data)==set(KEYS[:3]) and all(pin(v) for v in data.values()),"invalid replacement pins")
    return dict(data)

def fresh(value,now):
    return integer(now) and all(now<value[k] for k in DEADLINES)

def strict(raw):
    def unique(pairs):
        out={}
        for k,v in pairs:
            require(k not in out,"duplicate journal key");out[k]=v
        return out
    data=json.loads(raw,object_pairs_hook=unique)
    require(b.encoded(data)==raw,"noncanonical journal")
    return data

class Gate:
    def __init__(self,root):
        self.root=Path(root)
        require(self.root.is_dir() and not self.root.is_symlink(),"private journal directory required")
        s=self.root.stat();require(s.st_uid==os.geteuid() and s.st_mode&0o077==0,"insecure journal directory")
        self.path=self.root/"state.json"
        self.lock_path=self.root/"lock"

    @classmethod
    def create(cls,root,initial):
        now=clock();initial=binding(initial);require(fresh(initial,now),"initial binding expired")
        root=Path(root);root.mkdir(mode=0o700)
        self=cls(root);self.lock_path.touch(mode=0o600,exist_ok=False)
        with self.lock():
            self.write({"phase":"ACTIVE","generation":1,"last_tick":now,
                        "active":initial,"planned":None,"replacement":None})
        return self

    @contextmanager
    def lock(self,shared=False):
        fd=os.open(self.lock_path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            import stat
            s=os.fstat(fd);require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_mode&0o077==0,"unsafe lock")
            fcntl.flock(fd,fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
            yield
        finally:os.close(fd)

    def read(self):
        require(self.path.is_file() and not self.path.is_symlink(),"regular journal required")
        st=self.path.stat();require(st.st_uid==os.geteuid() and st.st_mode&0o077==0 and st.st_size<=LIMIT,"unsafe journal file")
        raw=self.path.read_bytes();require(len(raw)<=LIMIT,"journal size")
        s=strict(raw)
        require(type(s) is dict and set(s)=={"phase","generation","last_tick","active","planned","replacement","sha256"},"journal fields")
        body={k:v for k,v in s.items() if k!="sha256"}
        require(s["sha256"]==b.sha(b.canonical(body)),"journal seal")
        require(s["phase"] in PHASES and integer(s["generation"]) and s["generation"]>=1 and integer(s["last_tick"]),"journal state")
        old=binding(s["active"])
        if s["phase"] in ("ACTIVE","LOCKED"):
            require(s["planned"] is None and s["replacement"] is None,"unexpected pending binding")
        else:
            p=planned(s["planned"])
            require(all(p[k]!=old[k] for k in p),"retired credential reused")
            if s["phase"]=="VALIDATED":
                new=binding(s["replacement"])
                require(all(new[k]==p[k] for k in p) and new["crl_digest"]!=old["crl_digest"],"replacement mismatch")
            else:require(s["replacement"] is None,"premature replacement")
        return body

    def write(self,s):atomic(self.path,b.encoded(b.seal(s)))

    def snapshot(self):
        with self.lock(shared=True):return self.read()

    @contextmanager
    def admission(self,expected=None):
        # Hold reader lock through the actual request. Once begin_due persists
        # LOCKED, any subsequently admitted handler sees the denial.
        with ExitStack() as stack:
            try:
                stack.enter_context(self.lock(shared=True))
                s=self.read();now=clock()
                active=s["phase"]=="ACTIVE" and now>=s["last_tick"] and fresh(s["active"],now)
                if expected is not None:active=active and b.canonical(expected)==b.canonical(s["active"])
            except (OSError,ValueError,TypeError,KeyError):
                s=None;active=False
            yield s["active"] if active else None

    def begin_due(self,renew_before):
        require(integer(renew_before) and renew_before<=86400,"invalid fixture renewal threshold")
        with self.lock():
            s=self.read();now=clock()
            require(s["phase"]=="ACTIVE" and now>=s["last_tick"] and fresh(s["active"],now),"not active and current")
            if min(s["active"][k] for k in DEADLINES)-now>renew_before:return False
            self.write(dict(s,phase="LOCKED",last_tick=now));return True

    def issue(self,replacement):
        p=planned(replacement)
        with self.lock():
            s=self.read();now=clock()
            require(s["phase"]=="LOCKED" and now>=s["last_tick"],"issuance not authorized by locked stage")
            require(all(p[k]!=s["active"][k] for k in p),"old credential reused")
            self.write(dict(s,phase="ISSUED",planned=p,last_tick=now))

    def mark_revoked(self):
        # Trusted controller must have observed native token revoke and signed
        # CRL retirement, not inferred them from this marker.
        with self.lock():
            s=self.read();now=clock()
            require(s["phase"]=="ISSUED" and now>=s["last_tick"],"revocation stage order")
            self.write(dict(s,phase="REVOKED",last_tick=now))

    def validate(self,replacement):
        new=binding(replacement)
        with self.lock():
            s=self.read();now=clock()
            require(s["phase"]=="REVOKED" and now>=s["last_tick"] and fresh(new,now),"replacement not ready")
            require(all(new[k]==s["planned"][k] for k in s["planned"]) and new["crl_digest"]!=s["active"]["crl_digest"],"replacement mismatch")
            self.write(dict(s,phase="VALIDATED",replacement=new,last_tick=now))

    def activate(self,install):
        # Never revive the old generation. If install or state publication is
        # interrupted, the durable VALIDATED state still denies admissions.
        with self.lock():
            s=self.read();now=clock()
            require(s["phase"]=="VALIDATED" and now>=s["last_tick"] and fresh(s["replacement"],now),"activation not ready")
            new=s["replacement"]
            install(new)
            self.write({"phase":"ACTIVE","generation":s["generation"]+1,"last_tick":now,
                        "active":new,"planned":None,"replacement":None})

def interrupted(root,stage):
    g=Gate(root)
    if stage=="begin":
        require(g.begin_due(86400),"rotation was not due")
    elif stage=="revoked":g.mark_revoked()
    else:raise ValueError("unknown interruption")
    os._exit(97)

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("action",choices=("interrupt","admit"))
    ap.add_argument("--root",type=Path);ap.add_argument("--stage",choices=("begin","revoked"))
    a=ap.parse_args()
    if a.action=="admit":ap.exit(3,"DENIED: no operational authority\n")
    require(a.root is not None and a.stage is not None,"fixture arguments required")
    interrupted(a.root,a.stage)

if __name__=="__main__":main()
