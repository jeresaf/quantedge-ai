"""Create disposable evidence and isolated TLS materials for hosted qualification."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
from deployment.d13_mtls_qualification import ca,leaf
from deployment.d13_mtls_reservation import fingerprint
from quantedge import phase16_report as paper,phase15_report as research,control_centre as dashboard
from quantedge.experiment_registry import canonical
from quantedge import operational_audit as audit

def prepare(root):
    os.umask(0o077)
    root.mkdir(mode=0o700)
    evidence=root/"evidence";server=root/"server";client=root/"client";issuer=root/"issuer"
    for path in (evidence,server,client,issuer,root/"audit"):path.mkdir(mode=0o700)
    paper.create(evidence/"bundle")
    (evidence/"research.json").write_text(canonical(research.qualification())+"\n")
    passwords={role:secrets.token_urlsafe(32) for role in dashboard.ROLES}
    dashboard.provision(server/"credentials.json",passwords)
    (client/"passwords.json").write_text(canonical(passwords)+"\n")
    trust=ca(issuer,"fixture-root")
    srv=leaf(issuer,"server",trust,True)
    approved=leaf(issuer,"worker-old",trust)
    other=leaf(issuer,"other",trust)
    for target,pair,name in ((server,srv,"server"),(client,approved,"approved"),(client,other,"other")):
        for src,ext in zip(pair,("pem","key")):shutil.copyfile(src,target/(name+"."+ext))
    for target in (server,client):shutil.copyfile(trust[0],target/"ca.pem")
    pins={"paper_pin":hashlib.sha256((evidence/"bundle/packet.json").read_bytes()).hexdigest(),
            "research_pin":hashlib.sha256((evidence/"research.json").read_bytes()).hexdigest(),
            "client_pin":fingerprint(client/"approved.pem")}
    audit.create(root/"audit/requests.db",audit.identity(**pins))
    return pins

if __name__=="__main__":print(canonical(prepare(Path(sys.argv[1]))))
