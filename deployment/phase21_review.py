"""Pinned Phase 21A engineering evidence; never an independent approval or deployment."""
import argparse
import hashlib
import io
import json
import re
import stat
import subprocess
import tempfile
import zipfile
from pathlib import Path

BASELINE = "e3fd97be237013595d3ffc74ccea5bee5357a513"
FROZEN = "c58b52aa9dae371264157c9877429533a1f558dd"
PRIMARY = "66D15FDD87287219C8E15478D200CD702853E6D0"
SIGNER = "E617DCD4065C2AFC0B2CF7A7BA8BC08C0F691F94"
ASSET = "openbao_2.7.3_linux_amd64.tar.gz"
PINNED = {
    "evidence": ("b3230647b9aa2e77d3c73f7e299ae99fb365f17feb9237c1c9323a13b50b2dc8", 17076301710, 49966244040),
    "preflight-312": ("e5b62c4fc36b41a60fe8b56421ffd2cd884665ddc40872858e2d56a2dc2dc4c6", 17076702151, 49966243999),
    "preflight-313": ("20288e7183b7365fbbc2be66e15d1d74c69b457327cda32ed5839ba021ee94d6", 17075747725, 49966243999),
}
CI_RUNS = (49966243973, 49966243892, 49966244061, 49966243838, 49966243999,
           49966243905, 49966244040, 49966243899, 49966243902, 49966243861,
           49966244007, 49966243981, 49966243908, 49966243881, 49966243829, 49966243822)
EVIDENCE = set("SHA256SUMS binary.sha256 checksums.txt checksums.txt.gpgsig key.asc process-isolation.json qualification.json release.sha256 signature-status.txt".split())
PREFLIGHT = set("SHA256SUMS plan.json preflight.json proposed-auditor.json proposed-custodian.json proposed-gateway.json".split())
AUTHORITY = dict(production_admission=False, research_admission=False,
                 release_authorized=False, provider_connected=False, real_orders=0,
                 actual_api_spend=0, economic_evaluations=0, model_calls=0,
                 new_attempts_authorized=0, holdout_accessed=False,
                 real_data_acquired=False, promotion="BLOCKED")
LIMIT = 4 * 1024 * 1024
UIDS = dict(zip(("orchestrator","gateway","custodian","auditor","ledger","dashboard","recovery","unregistered","broker","openbao"), range(11001,11011)))
GAPS = [
    "Owner-approved production hosts, topology, install and service identity inventory",
    "Enforced network segmentation, firewall/DNS/TLS egress and provider-side revocation",
    "Independent CA/key custody, physical host boundary and broker compromise containment",
    "Independent durable audit sinks, blocking sink timeout and response-only commit ambiguity",
    "Unattended certificate rotation, CRL freshness/OCSP and distinct-UID reload",
    "Named administrator certificate binding, phishing-resistant MFA, rate limit and root recovery quorum",
    "Independent dual human approval, provider credential/billing custody, and D7/D8/D9 decisions",
]

def require(condition, message):
    if not condition:
        raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()

def seal(value):
    return dict(value, sha256=sha(canonical(value)))

def exact(data, expected):
    for k, v in expected.items():
        require(k in data and type(data[k]) is type(v) and data[k] == v, "unexpected " + k)

def verify_seal(data):
    require(isinstance(data, dict) and "sha256" in data, "missing seal")
    exact(data, {"sha256": sha(canonical({k:v for k,v in data.items() if k != "sha256"}))})

def parse(raw):
    def unique(pairs):
        d = {}
        for k, v in pairs:
            require(k not in d, "duplicate JSON key")
            d[k] = v
        return d
    return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

def inventory_zip(path, names, pin):
    p = Path(path)
    require(p.is_file() and p.stat().st_size <= LIMIT, "archive size")
    raw = p.read_bytes()
    require(sha(raw) == pin, "archive SHA mismatch")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries = z.infolist()
        require(len(entries) == len(names) and {x.filename for x in entries} == names, "archive inventory")
        require(sum(x.file_size for x in entries) <= LIMIT, "expanded archive too large")
        for x in entries:
            require(not x.is_dir() and not x.flag_bits & 1 and stat.S_IFMT(x.external_attr >> 16) in (0, stat.S_IFREG), "unsafe ZIP member")
        return {x.filename: z.read(x) for x in entries}

def inventory_dir(path, names):
    path = Path(path)
    require({p.name for p in path.iterdir()} == names, "directory inventory")
    result = {}
    for name in names:
        p = path / name
        require(p.is_file() and not p.is_symlink() and p.stat().st_size <= LIMIT, "unsafe evidence member")
        result[name] = p.read_bytes()
    require(sum(map(len, result.values())) <= LIMIT, "directory too large")
    return result

def manifest(files):
    expected = set(files) - {"SHA256SUMS"}
    seen = set()
    for line in files["SHA256SUMS"].decode("ascii").splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  (?:\./)?([A-Za-z0-9_.-]+)", line)
        require(m is not None, "malformed manifest")
        h, n = m.groups()
        require(n in expected and n not in seen and sha(files[n]) == h, "manifest mismatch: " + n)
        seen.add(n)
    require(seen == expected, "incomplete manifest")
    return len(seen)

def signature(files):
    # This verifies the upstream checksum signature, not the test evidence or binary.
    with tempfile.TemporaryDirectory() as td:
        p = Path(td)
        home = p / "gnupg"
        home.mkdir(mode=0o700)
        for n in ("key.asc", "checksums.txt", "checksums.txt.gpgsig"):
            (p/n).write_bytes(files[n])
        def gpg(*args):
            return subprocess.run(["gpg", "--no-options", "--homedir", str(home), "--batch", "--no-auto-key-retrieve", "--no-autostart", "--no-default-keyring", "--keyring", str(p/"trusted.gpg"), *args],
                                  check=True, capture_output=True, text=True, timeout=20).stdout
        gpg("--output", str(p/"trusted.gpg"), "--dearmor", str(p/"key.asc"))
        rows = [line.split(":") for line in gpg("--with-colons", "--fingerprint", "--list-keys").splitlines()]
        require(sum(r[0]=="pub" for r in rows)==1 and next(r[9] for r in rows if r[0]=="fpr")==PRIMARY, "unexpected signing key")
        status = gpg("--status-fd", "1", "--verify", str(p/"checksums.txt.gpgsig"), str(p/"checksums.txt"))
        valid = [line.split() for line in status.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
        require(len(valid)==1 and valid[0][2]==SIGNER and valid[0][-1]==PRIMARY, "unexpected signature")
        require(not any(x in status for x in ("BADSIG", "ERRSIG", "REVKEYSIG", "EXPKEYSIG", "EXPSIG")), "invalid signature status")
    matches = [line for line in files["checksums.txt"].decode("ascii").splitlines()
               if len(line.split())==2 and line.split()[1].lstrip("*")==ASSET]
    require(len(matches)==1 and files["release.sha256"].decode("ascii").strip()==matches[0], "release checksum mismatch")
    require(re.fullmatch(r"[0-9a-f]{64}", matches[0].split()[0]) is not None, "release hash")
    return matches[0].split()[0]

def cases(report, classification, count):
    exact(report, {"classification": classification, "case_count": count})
    require(isinstance(report["cases"], list) and len(report["cases"])==count, "case count mismatch")

def reconcile(files, commit):
    require(re.fullmatch(r"[0-9a-f]{40}", commit) is not None, "invalid candidate")
    entries = manifest(files)
    release = signature(files)
    q = parse(files["qualification.json"]); p = parse(files["process-isolation.json"])
    t = q["transport_qualification"]; a = q["admin_mfa_qualification"]
    for report in (q, p, t, a):
        verify_seal(report)
        exact(report, {"candidate_commit":commit, "independent_D7":"BLOCKED", "promotion":"BLOCKED", "provider_connected":False})
        exact(report, {"actual_provider_credential_loaded":False})
    for report in (q,p,a):
        exact(report, AUTHORITY)
    cases(q,"PHASE21_OPENBAO_ISOLATED_FIXTURE_ONLY",49)
    cases(t,"PHASE21_MTLS_BROKER_ISOLATED_FIXTURE_ONLY",125)
    cases(a,"PHASE21_ACTUAL_ADMIN_MFA_ISOLATED_FIXTURE_ONLY",97)
    cases(p,"PHASE21_LINUX_DISTINCT_UID_ISOLATED_FIXTURE_ONLY",53)
    cases(q["workload_qualification"],"ISOLATED_CERTIFICATE_AUTH_ONLY",15)
    outage=t["audit_outage_qualification"]; lifecycle=t["certificate_lifecycle_qualification"]
    exact(outage,{"classification":"ISOLATED_ACTUAL_AUDIT_OUTAGE_ONLY","case_count":21,"both_devices_failed_front_and_native_denied":True,"production_audit_independence":"NOT_ESTABLISHED"})
    exact(lifecycle,{"classification":"ISOLATED_REAL_CERTIFICATE_LIFECYCLE_ONLY","case_count":36,"existing_backend_bearer_survived_certificate_revocation_observed":True,"explicit_old_token_revocation_and_cross_role_replay_denial":True})
    exact(q,{"version":"2.7.3","loopback_only_namespace":True,"provider_side_revocation":"NOT_TESTED",
             "binary_sha256":files["binary.sha256"].decode("ascii").strip()})
    require(re.fullmatch(r"[0-9a-f]{64}",q["binary_sha256"]) is not None,"binary hash")
    exact(t,{"front_mtls":True,"mandatory_backend_mtls":True,"backend_tokens_not_exported":True,
             "native_bearer_replay_with_trusted_backend_certificate_observed":True,"production_identity":"NOT_ESTABLISHED"})
    exact(a,{"direct_recovery_entity_mutation_denied":True,"recovery_officer_scoped_suspension_request_only":True,
             "bootstrap_root_revoked":True,"independent_human_dual_approval":"NOT_ESTABLISHED"})
    exact(p,{"trusted_broker_process_contains_all_role_tokens":True,"production_host_isolation":"NOT_ESTABLISHED",
             "zero_capabilities_no_new_privs":True})
    exact(p["probe_counts"],{"file_read_write_denials":478,"directory_denials":190,"cross_process_denials":360})
    require(set(p["principals"])==set(UIDS),"principal inventory")
    for name,uid in UIDS.items():
        exact(p["principals"][name],{"uid":uid,"gid":uid,"capabilities":0,"supplementary_groups":0,"no_new_privs":True})
    return {"candidate_commit":commit,"manifest_entries":entries,"signed_release_checksum":release,
            "upstream_primary_fingerprint":PRIMARY,"upstream_signer_fingerprint":SIGNER,
            "runner_reported_binary_sha256":q["binary_sha256"],"binary_independently_rehashed":False,
            "report_hashes":{"openbao":q["sha256"],"transport":t["sha256"],"admin_mfa":a["sha256"],"process":p["sha256"]},
            "plan_sha256":q["plan_sha256"],"top_level_cases":{"openbao":49,"transport":125,"admin_mfa":97,"process":53},
            "top_level_total":324,"separately_reported_predecessor_cert_cases":15,
            "transport_subsets":{"audit_outage":21,"certificate_lifecycle":36},"distinct_uid_denial_probes":1028}

def pinned_review(evidence, preflight312, preflight313):
    inputs = dict(zip(PINNED,(evidence,preflight312,preflight313)))
    archives={k:inventory_zip(v,EVIDENCE if k=="evidence" else PREFLIGHT,PINNED[k][0]) for k,v in inputs.items()}
    fixture=reconcile(archives["evidence"],BASELINE)
    left=archives["preflight-312"]; right=archives["preflight-313"]
    require(left==right,"Python matrix evidence differs")
    require(manifest(left)==manifest(right)==5,"preflight manifest")
    plan=parse(left["plan.json"]); pre=parse(left["preflight.json"])
    for report in (plan,pre):
        verify_seal(report); exact(report,AUTHORITY)
        exact(report,{"candidate_commit":BASELINE,"classification":"PHASE21_IDENTITY_PREFLIGHT_ONLY","secret_loaded":False})
    exact(plan,{"review_baseline_commit":FROZEN,"sha256":fixture["plan_sha256"],"configuration_status":"PROPOSED_NOT_APPLIED"})
    exact(pre,{"plan_sha256":plan["sha256"],"actual_denied":490,"proposed_allowed":4,"proposed_denied":486,"independent_D7":"BLOCKED"})
    rows=pre["matrix"]
    require(len(rows)==490 and all(r["actual"]=="DENY" and r["proposed_acl"] in ("ALLOW","DENY") for r in rows),"matrix actual denial")
    require(len({(r["service"],r["path"],r["operation"]) for r in rows})==490 and sum(r["proposed_acl"]=="ALLOW" for r in rows)==4,"matrix coverage")
    for k in ("gateway","custodian","auditor"):
        require(parse(left["proposed-"+k+".json"])==plan["acl_documents"][k],"ACL export mismatch")
    return seal({"classification":"PHASE21A_ENGINEERING_EVIDENCE_RECONCILED_ONLY","fixture":fixture,
        "preflight":{"manifest_entries_per_archive":5,"byte_identical":True,"actual_denied":490,"proposed_grants":4,
                     "sha256":pre["sha256"]},
        "ci_receipt":{"source":"GitHub exact-commit push workflow and artifact metadata observed by engineering",
                      "commit":BASELINE,"successful_run_ids":list(CI_RUNS),"independently_signed":False,
                      "prior_failed_run":49965919444,
                      "artifacts":{k:dict(zip(("archive_sha256","artifact_id","run_id"),v)) for k,v in PINNED.items()}},
        "independent_D7":"BLOCKED","independent_review_signed":False,"production_gaps":GAPS,**AUTHORITY})

def prepare(review):
    verify_seal(review)
    exact(review,{"classification":"PHASE21A_ENGINEERING_EVIDENCE_RECONCILED_ONLY","independent_D7":"BLOCKED",**AUTHORITY})
    services={n:{"proposed_uid":uid,"host":None,"credential_reference":None,"egress":"DENY","unit_applied":False}
              for n,uid in UIDS.items() if n!="unregistered"}
    return seal({"classification":"PHASE21B_DEPLOYMENT_AUTOMATION_PREPARATION_ONLY","review_sha256":review["sha256"],
        "qualified_fixture_commit":BASELINE,"service_inventory":services,"configuration_applied":False,
        "host_provisioned":False,"secret_manager_endpoint":None,"provider_endpoint":None,
        "network_policy_applied":False,"owner_topology_confirmed":False,
        "independent_D7":"BLOCKED","independent_D8":"BLOCKED","independent_D9":"BLOCKED",
        "apply_supported":False,"pending_requirements":GAPS,**AUTHORITY})

def main():
    ap=argparse.ArgumentParser(description=__doc__); sub=ap.add_subparsers(dest="command",required=True)
    for cmd in ("review","prepare"):
        p=sub.add_parser(cmd)
        p.add_argument("--evidence",required=True);p.add_argument("--preflight-312",required=True)
        p.add_argument("--preflight-313",required=True);p.add_argument("--output",type=Path,required=True)
    p=sub.add_parser("current");p.add_argument("--directory",required=True);p.add_argument("--commit",required=True)
    sub.add_parser("apply")
    args=ap.parse_args()
    if args.command=="apply":
        ap.exit(3,"DENIED: no deployment authority or implementation in this preparation batch\n")
    if args.command=="current":
        print(canonical(seal({"classification":"CURRENT_FIXTURE_EVIDENCE_RECONCILED_ONLY",
                              "fixture":reconcile(inventory_dir(args.directory,EVIDENCE),args.commit),
                              "independent_D7":"BLOCKED",**AUTHORITY})).decode())
        return
    r=pinned_review(args.evidence,args.preflight_312,args.preflight_313)
    value=r if args.command=="review" else prepare(r)
    with args.output.open("xb") as f:
        f.write(canonical(value)+b"\n")
    print(value["classification"],value["sha256"])

if __name__=="__main__":
    main()
