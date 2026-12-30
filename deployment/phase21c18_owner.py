"""Owner cold-evidence assembly and independent signature verification.

A valid signature proves possession of a reviewer-enrolled key, not physical
independence or truthful custody. The result never authorizes promotion.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
from deployment import phase21b_boundary as b
from deployment import phase21b_operations as o
from deployment import phase21c13_authority as a
from deployment import phase21c14_native_bridge as n
from deployment import phase21c16_network as x
from deployment import phase21c18_qualification as q
from deployment import phase21c18_recovery as cold
require=b.require
TRUST_CLASS="QE21C18_EXTERNAL_OWNER_REVIEW_TRUST_V1"
NODE_CLASS="QE21C18_OWNER_NODE_ATTESTATION_ONLY"
REVIEW_CLASS="QE21C18_INDEPENDENT_REVIEW_ATTESTATION_ONLY"
REVIEW_STATEMENT="I_REVIEWED_OWNER_VM_INDEPENDENCE_COLD_STOPS_AND_PUBLIC_EVIDENCE"
NODE_STATEMENT="I_REVIEWED_THIS_DISPOSABLE_NODE_ROLE_AND_EVIDENCE"
SIGNERS=(*x.NODES,"reviewer")
NODE_FIELDS=("classification","candidate","network_pin","challenge","trust_pin","protocol_pin","role","host_pin",
             "uid","statement","owner_preflight","production_admission")
REVIEW_FIELDS=("classification","candidate","network_pin","challenge","trust_pin","protocol_pin","node_signature_pins",
               "statement","production_admission")

def key_der(path,certificate=False):
    raw=a.regular(path,16384)
    if certificate:
        raw=subprocess.run(["openssl","x509","-pubkey","-noout"],input=raw,capture_output=True,check=True,timeout=10).stdout
    # exact public key type, canonical DER (Ed25519 SPKI 44 bytes).
    der=subprocess.run(["openssl","pkey","-pubin","-outform","DER"],input=raw,capture_output=True,check=True,timeout=10).stdout
    require(len(der)==44 and der.startswith(bytes.fromhex("302a300506032b6570032100")),"Ed25519 public key required")
    return der

def load_trust(path,pin,keys):
    tr=a.read(path);require(a.pin(pin) and a.digest(tr)==pin,"external trust pin mismatch")
    a.exact(tr,("classification","candidate","network_pin","challenge","signers"))
    require(tr["classification"]==TRUST_CLASS and a.pin(tr["network_pin"]) and a.nonce(tr["challenge"]),"review trust schema")
    b.candidate(tr["candidate"]);a.exact(tr["signers"],SIGNERS)
    require({f.name for f in keys.iterdir()}=={role+".pem" for role in SIGNERS},"exact review key inventory")
    ders={}
    for role in SIGNERS:
        key=keys/(role+".pem")
        require(a.pin(tr["signers"][role]) and b.sha(a.regular(key,16384))==tr["signers"][role],"review signing pin")
        ders[role]=key_der(key)
    require(len(set(ders.values()))==len(SIGNERS),"review key reuse")
    return tr,ders

def trust_for_protocol(out,trust_path,trust_pin,keys):
    tr,ders=load_trust(trust_path,trust_pin,keys)
    require({p.name for p in out.iterdir()}==q.FILES,"exact owner protocol inventory")
    proof=q.verify_protocol(out,tr["candidate"],tr["network_pin"],x.OWNER)
    service_keys={key_der(out/(name+".pem"),True) for name in q.CERTS}
    service_keys|={key_der(out/(name+".pem")) for name in q.SIGNERS}
    require(not service_keys.intersection(ders.values()),"review key must be independent of service key")
    # Bind every public entry, including raw signatures and snapshot/rollback receipts.
    protocol_pin=a.digest({"proof":proof,"evidence":q.hashes(out),"c17_summary_pin":q.C17_SUMMARY_PIN})
    return tr,proof,protocol_pin

def node_body(tr,trust_pin,protocol_pin,t,role):
    require(role in x.NODES,"owner attestation role")
    return {"classification":NODE_CLASS,"candidate":tr["candidate"],"network_pin":tr["network_pin"],
            "challenge":tr["challenge"],"trust_pin":trust_pin,"protocol_pin":protocol_pin,"role":role,
            "host_pin":t["nodes"][role]["host_pin"],"uid":x.UIDS[role],"statement":NODE_STATEMENT,
            "owner_preflight":True,"production_admission":False}

def signer(root,role,tr,keys):
    a.private_dir(root);a.regular(root/"key.pem",16384,True)
    require(b.sha(a.regular(root/"public.pem",16384))==tr["signers"][role]
            and key_der(root/"public.pem")==key_der(keys/(role+".pem")),"local signing key mismatch")
    return root

def sign_node(out,trust_path,trust_pin,keys,root,role,sign_dir,statement,attest):
    require(statement==NODE_STATEMENT,"explicit owner node review required")
    tr,proof,pp=trust_for_protocol(out,trust_path,trust_pin,keys)
    _,c,_,_,t=x.materials(root,tr["network_pin"])
    require(t["scope"]==x.OWNER and t==a.read(out/"network.json"),"actual owner network binding")
    x.preflight(c,t,role,attest)
    return o.signed(signer(sign_dir,role,tr,keys),node_body(tr,trust_pin,pp,t,role))

def verify_nodes(out,tr,trust_pin,protocol_pin,keys,attestations):
    t=a.read(out/"network.json");pins={}
    for role in x.NODES:
        row=a.read(attestations/(role+".json"))
        body=o.verify_signed(keys/(role+".pem"),row,NODE_FIELDS)
        require(b.encoded(body)==b.encoded(node_body(tr,trust_pin,protocol_pin,t,role)),"owner node claim mismatch")
        pins[role]=a.digest(row)
    return pins

def review_body(tr,trust_pin,protocol_pin,nodes):
    return {"classification":REVIEW_CLASS,"candidate":tr["candidate"],"network_pin":tr["network_pin"],
            "challenge":tr["challenge"],"trust_pin":trust_pin,"protocol_pin":protocol_pin,"node_signature_pins":nodes,
            "statement":REVIEW_STATEMENT,"production_admission":False}

def sign_review(out,trust_path,trust_pin,keys,attestations,sign_dir,statement):
    require(statement==REVIEW_STATEMENT,"explicit independent reviewer statement required")
    tr,proof,pp=trust_for_protocol(out,trust_path,trust_pin,keys)
    require({p.name for p in attestations.iterdir()}=={r+".json" for r in x.NODES},"node claim inventory")
    nodes=verify_nodes(out,tr,trust_pin,pp,keys,attestations)
    return o.signed(signer(sign_dir,"reviewer",tr,keys),review_body(tr,trust_pin,pp,nodes))

def verify_owner(out,trust_path,trust_pin,keys,attestations):
    tr,proof,pp=trust_for_protocol(out,trust_path,trust_pin,keys)
    require({p.name for p in attestations.iterdir()}=={r+".json" for r in SIGNERS},"owner attestation inventory")
    nodes=verify_nodes(out,tr,trust_pin,pp,keys,attestations)
    review=o.verify_signed(keys/"reviewer.pem",a.read(attestations/"reviewer.json"),REVIEW_FIELDS)
    require(b.encoded(review)==b.encoded(review_body(tr,trust_pin,pp,nodes)),"independent reviewer claim mismatch")
    return {"classification":"QE21C18_OWNER_PUBLIC_EVIDENCE_SIGNATURES_VERIFIED_ONLY",
            "candidate":tr["candidate"],"network_pin":tr["network_pin"],"challenge":tr["challenge"],
            "trust_pin":trust_pin,"protocol_pin":pp,"reviewer_attestation_verified":True,
            "node_attestations_verified":len(nodes),"protocol":proof,"physical_independence_machine_proven":False,
            "owner_vm_acceptance":False,"owner_acceptance_requires_external_decision":True,**b.AUTHORITY}

def assemble(raw,public,out,commit,pin):
    """Assemble public-only component files recorded by owner custodians."""
    require(not out.exists() and not out.is_symlink(),"fresh protocol output")
    def read(name):return a.read(raw/name)
    cp={label:{key:read("checkpoints/"+label+"-"+key+".json") for key in ("authority","floor","native")}
        for label in ("stale","current","final")}
    snaps=[read("snapshots/"+label+"-"+role+".json") for label in cold.LABELS for role in cold.ROLES]
    trials=[read("trials/"+name+".json") for name in ("native-stale","native-authority-stale","native-authority-current","floor-stale","floor-current")]
    rows=[read("applications/"+str(i)+".json") for i in range(8)]
    ops=[read("operator/"+str(i)+".json") for i in range(2)]
    out.mkdir(mode=0o700)
    try:
        for name in ("config","native","floor-binding","network"):
            (out/(name+".json")).write_bytes(a.regular(public/(name+".json")))
        for name in (*q.CERTS,*q.SIGNERS):
            (out/(name+".pem")).write_bytes(a.regular(public/(name+".pem"),16384))
        for name,obj in (("checkpoints",cp),("snapshot-receipts",snaps),("rollback-observations",trials),
                         ("application-observations",rows),("operator-observations",ops)):
            (out/(name+".json")).write_bytes(b.encoded(obj))
        return q.verify_protocol(out,commit,pin,x.OWNER)
    except BaseException:shutil.rmtree(out);raise

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("assemble","node-sign","review-sign","verify","native-observation"))
    cli.add_argument("--bundle",type=Path);cli.add_argument("--raw",type=Path);cli.add_argument("--public",type=Path)
    cli.add_argument("--commit");cli.add_argument("--pin");cli.add_argument("--trust",type=Path);cli.add_argument("--trust-pin")
    cli.add_argument("--keys",type=Path);cli.add_argument("--attestations",type=Path);cli.add_argument("--root",type=Path)
    cli.add_argument("--role",choices=x.NODES);cli.add_argument("--sign-dir",type=Path);cli.add_argument("--statement");cli.add_argument("--attest")
    args=cli.parse_args()
    try:
        if args.action=="assemble":result=assemble(args.raw,args.public,args.bundle,args.commit,args.pin)
        elif args.action=="native-observation":
            _,c,_,_,t=x.materials(args.root,args.pin);require(t["scope"]==x.OWNER,"owner native observation only")
            # Role preflight and run check; the native administrator supplies
            # the actual KV API response via stdin, not a token or private key.
            x.preflight(c,t,"native",args.attest)
            raw=sys.stdin.buffer.read(a.MAX_BYTES+1);require(len(raw)<=a.MAX_BYTES,"native response size")
            result=n.observation(a.strict(raw),c["run"])
        elif args.action=="node-sign":
            result=sign_node(args.bundle,args.trust,args.trust_pin,args.keys,args.root,args.role,args.sign_dir,args.statement,args.attest)
        elif args.action=="review-sign":
            result=sign_review(args.bundle,args.trust,args.trust_pin,args.keys,args.attestations,args.sign_dir,args.statement)
        else:result=verify_owner(args.bundle,args.trust,args.trust_pin,args.keys,args.attestations)
        print(b.encoded(result).decode(),end="")
    except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError) as exc:
        print("BLOCKED: "+type(exc).__name__,file=sys.stderr);sys.exit(3)
if __name__=="__main__":main()
