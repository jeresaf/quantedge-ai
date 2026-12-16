"""Phase 19B cross-component fixture integration against actual local TLS.

Monetary fixture is separate from paper capital. Research packet and paper
agenda are parallel inputs, not a causal live strategy-to-order pipeline.
"""
import argparse
import base64
from datetime import date
import hashlib
import http.client
import json
from pathlib import Path
import ssl
from tempfile import TemporaryDirectory
from threading import Thread
from . import control_read_models as models,control_centre as web,private_dashboard as private
from . import operational_audit as audit,provider_monetary as money,phase18_report as deployment
from . import phase15_report as research,phase16_report as paper
from .admission import require_open,protect_dates,AdmissionBlocked
from .agent_profiles import adapter
from .experiment_registry import canonical,digest
from .point_in_time_fixture import AUTHORITY
from deployment.phase18_prepare import prepare

CLASS="PHASE19_CROSS_COMPONENT_FIXTURE_ONLY"
CASES=(("viewer","/",200),("auditor","/intelligence",200),
       ("auditor","/research",200),("viewer","/portfolio",200),
       ("administrator","/operations",200),("administrator","/administration",200),
       ("viewer","/research",403),("viewer","/administration",403),
       ("viewer","/metrics",403),("auditor","/metrics",200))
def require(ok,message):
    if not ok:raise ValueError(message)

def denied(call,exc):
    try:call()
    except exc:return True
    raise ValueError("forbidden operation succeeded")

def reconcile(root,pins):
    root=Path(root)
    config=audit.identity(**pins)
    evidence=root/"evidence";bundle=evidence/"bundle";rp=evidence/"research.json"
    s=models.load(bundle,pins["paper_pin"],rp,pins["research_pin"])
    p=models.paper_packet(bundle,pins["paper_pin"])
    rr=research.verify(rp,pins["research_pin"])
    for r in (s,p,rr):research.authority(r)
    require(s["packet_sha256"]==p["sha256"] and s["research"]["packet_sha256"]==rr["packet_sha256"]
            and s["research"]["file_sha256"]==config["research_pin"] and s["file_sha256"]==config["paper_pin"],
            "dashboard source linkage mismatch")
    require([(x["scenario"],x["status"],x["gate"]) for x in s["intelligence"]]==
            [("nominal","COMPLETE","ALLOW_FIXED_FIXTURE"),("risk_veto","VETOED","DENY")],
            "specialist gateway mismatch")
    require(s["portfolio"]["head"]==p["bound_portfolio"]["head"]
            and s["portfolio"]["fills"]==p["bound_portfolio"]["fills"]
            and s["portfolio"]["lifecycle"]==p["bound_portfolio"]["lifecycle"]
            and len(s["portfolio"]["fills"])==4 and len(s["portfolio"]["lifecycle"])==6
            and all(x["restored_equal"] and x["reconciled"] for x in s["portfolio"]["recoveries"]),
            "paper projection mismatch")
    require(len(s["research"]["missing_references"])==12 and s["research"]["economic_evaluations"]==0,
            "research boundary mismatch")
    return s

def run():
    with TemporaryDirectory(prefix="qe19-fixture-") as directory:
        root=Path(directory)/"fixture";pins=prepare(root)
        config=audit.identity(**pins)
        s=reconcile(root,pins)
        m=money.qualification()
        require(m["status"]=="PASS_OFFLINE_MONETARY_FIXTURES_ONLY" and len(m["cases"])==13
                and m["race"]=={"contenders":4,"winners":2,"denied":2}
                and all(type(m[k]) is int and m[k]==0 for k in ("actual_api_spend","model_calls","economic_evaluations","real_orders"))
                and all(m[k] is False for k in ("provider_connected","credential_loaded","research_admission","production_admission","release_authorized"))
                and m["promotion"]=="BLOCKED","monetary boundary mismatch")
        guards={"research":denied(require_open,AdmissionBlocked),
                "holdout":denied(lambda:protect_dates(date(2025,2,1),date(2025,12,31)),AdmissionBlocked),
                "external_adapter":denied(lambda:adapter("external-provider"),PermissionError),
                "wrong_paper_pin":denied(lambda:models.paper_packet(root/"evidence/bundle","0"*64),ValueError),
                "wrong_research_pin":denied(lambda:models.research_view(root/"evidence/research.json","0"*64),ValueError),
                "wrong_audit_identity":denied(lambda:audit.snapshot(root/"audit/requests.db",audit.identity(
                    pins["paper_pin"],"0"*64,pins["client_pin"])),ValueError)}
        credentials=web.load_credentials(root/"server/credentials.json")
        passwords=json.loads((root/"client/passwords.json").read_text())
        ctx=private.context(root/"server/server.pem",root/"server/server.key",root/"server/ca.pem")
        client=ssl.create_default_context(cafile=str(root/"client/ca.pem"))
        client.minimum_version=client.maximum_version=ssl.TLSVersion.TLSv1_3
        client.load_cert_chain(str(root/"client/approved.pem"),str(root/"client/approved.key"))
        path=root/"audit/requests.db"
        with private.PrivateServer(0,credentials,s,ctx,pins["client_pin"],path,config) as server:
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            responses=[]
            try:
                for role,route,expected in CASES:
                    token=base64.b64encode((role+":"+passwords[role]).encode()).decode()
                    conn=http.client.HTTPSConnection("localhost",server.server_port,context=client,timeout=10)
                    try:
                        conn.connect();require(conn.sock.version()=="TLSv1.3","TLS version mismatch")
                        conn.request("GET",route,headers={"Authorization":"Basic "+token})
                        result=conn.getresponse();body=result.read()
                        require(result.status==expected and result.getheader("Cache-Control")=="no-store","HTTP role or security mismatch")
                        if expected==200 and route!="/metrics":
                            # Compare the actual body with the exact verified read model projection;
                            # audit rendering uses its prefix before this request.
                            a=audit.snapshot(path,config);prefix=a["events"][:-1]
                            view={"retained":len(prefix),"total":len(prefix),"events":prefix,
                                  "persistent":True,"head":prefix[-1]["sha256"] if prefix else digest(config),
                                  "alerts":[]}
                            if route=="/operations":
                                # No alerts have triggered before this route in the fixed agenda.
                                require(body==web.render(route,role,s,view),"operations projection mismatch")
                            else:require(body==web.render(route,role,s),"HTTP projection mismatch")
                        if route=="/metrics" and expected==200:
                            r=json.loads(body);a=audit.snapshot(path,config)
                            require(r["audit_count"]==a["total"]-1 and r["audit_head"]==a["events"][-2]["sha256"]
                                    and r["production_admission"] is False,"metrics prefix mismatch")
                        responses.append({"role":role,"route":route,"status":result.status,
                                          "body_sha256":hashlib.sha256(body).hexdigest()})
                    finally:conn.close()
            finally:server.shutdown();thread.join(5)
        a=deployment.audit_chain(audit.snapshot(path,config),config)
        require([(e["role"],e["route"],e["status"]) for e in a["events"]]==list(CASES),
                "HTTP to audit reconciliation mismatch")
        require(reconcile(root,pins)==s,"read model changed during requests")
        body={"schema":1,"classification":CLASS,"status":"PASS_OFFLINE_CROSS_COMPONENT_FIXTURES_ONLY",
              "paper_pin":pins["paper_pin"],"research_pin":pins["research_pin"],
              "paper_packet_sha256":s["packet_sha256"],"research_packet_sha256":s["research"]["packet_sha256"],
              "agent_heads":{x["scenario"]:x["head"] for x in s["intelligence"]},
              "paper_head":s["portfolio"]["head"],"monetary_report_sha256":m["sha256"],"monetary_cases":13,
              "research_missing_references":s["research"]["missing_references"],
              "simulated_fills":4,"simulated_lifecycle_transitions":6,"verified_recoveries":4,
              "http_checks":responses,"audit_config":config,"audit":a,"guards":guards,
              "research_to_portfolio_causal_execution":"NOT_IMPLEMENTED",
              "provider_to_portfolio_capital_link":"NOT_IMPLEMENTED",
              "actual_capital_allocated":False,**AUTHORITY}
        return dict(body,sha256=digest(body))

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();r=run()
    with a.output.open("x") as f:f.write(canonical(r)+"\n")
    print(canonical({"classification":CLASS,"http_checks":len(r["http_checks"]),"audit_events":r["audit"]["total"],
                     "guards":r["guards"],"sha256":r["sha256"],"promotion":"BLOCKED"}))

if __name__=="__main__":main()
