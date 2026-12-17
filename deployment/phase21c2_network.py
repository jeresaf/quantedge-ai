"""Actual application-listener network boundary for the disposable Phase 21C.2 fixture.

The caller must create a new, loopback-only network namespace BEFORE launching
the application. Only that namespace is modified. The original unfiltered
legacy fixture remains independent. No host configuration or external routes.
"""
import json
import os
from pathlib import Path
import socket
import subprocess

from deployment import phase21b_boundary as b

IDS={**b.ROLES,"unregistered":11008}
# Root is the trusted fixture supervisor, not an application principal.
TARGETS={"broker":18201,"openbao":18200}
GRANTS={("gateway","broker"),("custodian","broker"),("auditor","broker"),("broker","openbao")}
SOURCES=tuple(IDS)+("supervisor",)
TABLE="qe21c2_integrated"
DENY="denied-new-or-other"
LABELS={"grant-"+a+"-"+d for a,d in GRANTS}|{DENY}
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C"}
APP_CASES={"post_policy_gateway_read":200,"post_policy_custodian_rotate":200,
           "post_policy_gateway_read_v3":200,"post_policy_auditor_metadata":200,
           "post_policy_wrong_role_denied":403,"post_policy_bearer_injection_denied":403,
           "post_policy_stale_cas_denied":400,"post_policy_final_state":200}

def require(ok,msg):b.require(ok,msg)

def rules():
    lines=["table inet "+TABLE+" {"," chain input {",
           "  type filter hook input priority 0; policy drop;",
           '  iifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 ct state established accept',
           '  iifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport { 18200, 18201 } ct state new accept',
           " }"," chain output {","  type filter hook output priority 0; policy drop;",
           '  oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 ct state established accept']
    for source,target in sorted(GRANTS):
        lines.append(f'  oifname "lo" meta skuid {IDS[source]} ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport {TARGETS[target]} ct state new counter accept comment "grant-{source}-{target}"')
    lines.extend(['  counter drop comment "'+DENY+'"'," }"," chain forward {",
                  "  type filter hook forward priority 0; policy drop;"," }","}",""])
    return "\n".join(lines)

def counters(doc):
    rows={}
    for element in doc["nftables"]:
        row=element.get("rule",{})
        if (row.get("family"),row.get("table"),row.get("chain"))!=("inet",TABLE,"output"):continue
        label=row.get("comment")
        if not label:continue
        values=[e["counter"]["packets"] for e in row["expr"] if "counter" in e]
        require(label not in rows and len(values)==1 and type(values[0]) is int and 0<=values[0]<2**63,
                "invalid packet counters")
        rows[label]=values[0]
    require(set(rows)==LABELS,"counter inventory mismatch")
    return rows

def check_delta(before,after,source,target,outcome):
    require(set(before)==set(after)==LABELS,"counter inventory mismatch")
    for k in LABELS:
        require(type(before[k]) is type(after[k]) is int and 0<=before[k]<=after[k]<2**63,"nonmonotonic counters")
    allowed=(source,target) in GRANTS
    expected="CONNECTED" if allowed else "CONNECT_TIMEOUT"
    require(outcome==expected,"network outcome mismatch: "+source+" -> "+target)
    label="grant-"+source+"-"+target if allowed else DENY
    delta=after[label]-before[label]
    require(delta>=1,"network outcome lacks matching packet counter")
    return delta

def probe(target):
    require(type(target) is str and target in TARGETS,"unknown fixture target")
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
        sock.settimeout(.8)
        try:sock.connect(("127.0.0.1",TARGETS[target]))
        except TimeoutError:return "CONNECT_TIMEOUT"
        # A refused connection, TLS failure, or other error is not firewall denial.
        return "CONNECTED"

def namespace_guard(before,after):
    require(os.geteuid()==0 and os.getpid()!=1 and os.getppid()==1,"private PID namespace root child required")
    require(type(before) is str and type(after) is str and before!=after and
            os.readlink("/proc/self/ns/net")==after,"new network namespace required")
    require({name for _,name in socket.if_nameindex()}=={"lo"},"only loopback allowed")
    require(not any(line.split()[1]=="00000000" for line in Path("/proc/net/route").read_text().splitlines()[1:] if line.split()),
            "default route forbidden")

class Boundary:
    def __init__(self,before,after):
        namespace_guard(before,after)
        self.before,self.after=before,after;self.applied=False
        self.nft="/usr/sbin/nft"
    def run(self,args,raw=None):
        namespace_guard(self.before,self.after)
        return subprocess.run([self.nft,*args],input=raw,env=ENV,capture_output=True,check=True,timeout=15).stdout
    def apply(self):
        require(not self.applied,"duplicate firewall application")
        require(not self.run(["list","tables"]).strip(),"unexpected existing namespace tables")
        raw=rules().encode()
        self.run(["-c","-f","-"],raw)
        self.run(["-f","-"],raw)
        self.applied=True
        self.snapshot()
    def snapshot(self):
        require(self.applied,"firewall not applied")
        return counters(json.loads(self.run(["-j","list","table","inet",TABLE])))
    def exercise(self,query,req,processes,ids,v2):
        require(ids==IDS and set(processes)==set(IDS),"runtime principal inventory mismatch")
        require(all(p.poll() is None for p in processes.values()),"fixture process not alive")
        self.apply()
        matrix=[]
        for source in SOURCES:
            for target in TARGETS:
                before=self.snapshot()
                if source=="supervisor":outcome=probe(target)
                else:
                    result=query(source,"network",target=target)
                    require(result.get("identity",{}).get("uid")==IDS[source],"network probe principal mismatch")
                    outcome=result.get("outcome")
                after=self.snapshot()
                delta=check_delta(before,after,source,target,outcome)
                matrix.append({"source":source,"target":target,"outcome":outcome,"counter_delta":delta})
        # Use same actual broker/BAO listeners, role certificate mapping, tokens
        # and data state as before enforcement, not a separate echo server.
        import secrets
        v3="fabricated-"+secrets.token_hex(24)
        data_path="/qe-provider/data/openai";meta_path="/qe-provider/metadata/openai"
        require(req("post_policy_gateway_read","gateway","GET",data_path,200)=={"fixture":v2,"version":2},"pre-existing state missing")
        require(req("post_policy_custodian_rotate","custodian","POST",data_path,200,{"cas":2,"fixture":v3})=={"version":3},"post-policy rotation failed")
        require(req("post_policy_gateway_read_v3","gateway","GET",data_path,200)=={"fixture":v3,"version":3},"post-policy read mismatch")
        require(req("post_policy_auditor_metadata","auditor","GET",meta_path,200)=={"version":3},"metadata mismatch")
        require(req("post_policy_wrong_role_denied","auditor","GET",data_path,403)=={"error":"denied"},"role denial mismatch")
        require(req("post_policy_bearer_injection_denied","gateway","GET",data_path,403,headers={"X-Vault-Token":"fabricated-noncredential"})=={"error":"denied"},"injected bearer not denied")
        req("post_policy_stale_cas_denied","custodian","POST",data_path,400,{"cas":2,"fixture":v2})
        require(req("post_policy_final_state","gateway","GET",data_path,200)=={"fixture":v3,"version":3},"stale CAS modified state")
        require(all(p.poll() is None for p in processes.values()),"fixture process exited")
        final=self.snapshot()
        return {"classification":"PHASE21C2_PRIVATE_NAMESPACE_APPLICATION_NETWORK_FIXTURE_ONLY",
                "rules_sha256":b.sha(rules().encode()),"matrix":matrix,"allowed":4,"denied":18,
                "packet_counters":final,"application_case_statuses":APP_CASES.copy(),"actual_application_case_count":8,
                "same_running_broker_and_openbao":True,"root_authority_revoked_before_policy":True,
                "host_firewall_applied":False,"external_egress_tested":False,
                "systemd_application_units_deployed":False,"namespace_created_by_collector":True},v3

def verify_report(report):
    require(type(report) is dict,"network report object required")
    matrix=report.get("matrix");final=report.get("packet_counters")
    require(type(matrix) is list and len(matrix)==22 and type(final) is dict and set(final)==LABELS,"network evidence inventory")
    expected={(s,t) for s in SOURCES for t in TARGETS};seen=set();min_counts=dict.fromkeys(LABELS,0)
    for row in matrix:
        require(type(row) is dict and set(row)=={"source","target","outcome","counter_delta"},"unexpected matrix row")
        source,target=row["source"],row["target"]
        require(type(source) is str and type(target) is str and (source,target) in expected-seen,"duplicate or invalid direction")
        seen.add((source,target));allowed=(source,target) in GRANTS
        require(row["outcome"]==("CONNECTED" if allowed else "CONNECT_TIMEOUT"),"matrix outcome mismatch")
        delta=row["counter_delta"];require(type(delta) is int and 0<delta<2**63,"missing packet counter delta")
        min_counts["grant-"+source+"-"+target if allowed else DENY]+=delta
    require(seen==expected,"incomplete matrix")
    require(all(type(final[k]) is int and min_counts[k]<=final[k]<2**63 for k in LABELS),"counter totals do not corroborate probes")
    expected_report={"classification":"PHASE21C2_PRIVATE_NAMESPACE_APPLICATION_NETWORK_FIXTURE_ONLY",
                     "rules_sha256":b.sha(rules().encode()),"matrix":matrix,"allowed":4,"denied":18,
                     "packet_counters":final,"application_case_statuses":APP_CASES,"actual_application_case_count":8,
                     "same_running_broker_and_openbao":True,"root_authority_revoked_before_policy":True,
                     "host_firewall_applied":False,"external_egress_tested":False,
                     "systemd_application_units_deployed":False,"namespace_created_by_collector":True}
    require(b.canonical(report)==b.canonical(expected_report),"network report scope mismatch")
