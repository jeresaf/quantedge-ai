"""Phase 12A synthetic-only intelligence routing rehearsal.

A deterministic control-plane contract, not a model, simulator, or research
admission path. No provider, dataset loader, executable tool, or order handle
is accepted. All rehearsal observations are fixed fabricated branch fixtures.
"""
from dataclasses import dataclass,asdict
import argparse
from .experiment_registry import digest,canonical

@dataclass(frozen=True)
class Role:
    name:str
    action:str
    requires:tuple[str,...]
    product:str
    reuse:tuple[str,...]

# Roles describe the intended control plane. Existing financial and research
# components remain the sole owners of their respective execution boundaries.
ROLES=(
    Role("SUPERVISOR","scope_fixture",(),"bounded_task",("research_scheduler","signed_budget")),
    Role("MARKET_INTELLIGENCE","describe_fixture",("SUPERVISOR",),"observation",("unified_features","feed_health")),
    Role("RESEARCH","draft_hypothesis",("MARKET_INTELLIGENCE",),"proposal",("agent_contracts","research_lab")),
    Role("STRATEGY","draft_specification",("RESEARCH",),"candidate_spec",("campaign","agent_contracts")),
    Role("VALIDATION","review_design",("STRATEGY",),"validation_review",("validation","paired_inference","qualification")),
    Role("RISK","review_limits",("VALIDATION",),"risk_review",("portfolio","target_controls")),
    Role("PORTFOLIO","draft_allocation",("RISK",),"allocation_design",("portfolio","portfolio_journal")),
    Role("EXECUTION","draft_simulation",("PORTFOLIO",),"simulation_design",("paper_execution","synthetic_pipeline")),
    Role("LEARNING","draft_followup",("EXECUTION",),"followup_proposal",("research_report","calibration")),
)
MONITOR=Role("MONITOR","summarize_route",(),"route_report",("admin","agent_audit"))
BY_NAME={r.name:r for r in (*ROLES,MONITOR)}
SCENARIOS=("nominal","data_gap","validation_veto","risk_veto")
STOP_AT={"data_gap":"MARKET_INTELLIGENCE","validation_veto":"VALIDATION","risk_veto":"RISK"}

def authorize_design(role,action):
    """An exact role/action allowlist. It grants design authority only."""
    if type(role) is not str or type(action) is not str or role not in BY_NAME or BY_NAME[role].action!=action:
        raise PermissionError("intelligence design capability denied")
    return BY_NAME[role]

def architecture():
    seen=set()
    for role in ROLES:
        if role.name in seen or not set(role.requires)<=seen:
            raise RuntimeError("invalid role dependency order")
        seen.add(role.name)
    result={"schema":1,"classification":"SYNTHETIC_DESIGN_ONLY",
            "roles":[asdict(r) for r in (*ROLES,MONITOR)],
            "monitor_policy":"always_terminal_summary",
            "authority":{"real_data":False,"paid_provider":False,"economic_evaluation":False,
                         "holdout_access":False,"orders":False,"promotion":False},
            "execution_owner":"existing_signed_synthetic_worker_only",
            "orchestration":"native_python_reference",
            "independent_admission_required":True}
    return dict(result,sha256=digest(result))

def rehearse(scenario="nominal"):
    """Exercise fixed routing decisions without invoking any role implementation."""
    if type(scenario) is not str or scenario not in SCENARIOS:
        raise ValueError("unknown fixed synthetic scenario")
    plan=architecture()
    task={"architecture_sha256":plan["sha256"],"scenario":scenario,
          "fixture":"phase12a-routing-v1"}
    previous=digest(task);events=[];statuses={};hashes={}
    def emit(role,status,reason,parents):
        nonlocal previous
        authorize_design(role.name,role.action)
        event={"seq":len(events)+1,"role":role.name,"action":role.action,
               "product":role.product,"status":status,"reason":reason,
               "input_receipts":{p:hashes[p] for p in parents},"previous":previous}
        previous=digest(event)
        events.append(dict(event,sha256=previous))
        statuses[role.name]=status;hashes[role.name]=previous
    for role in ROLES:
        if any(statuses[p]!="DESIGN_ROUTED" for p in role.requires):
            emit(role,"NOT_ROUTED","upstream_veto",role.requires)
        elif STOP_AT.get(scenario)==role.name:
            emit(role,"FIXTURE_VETO",scenario,role.requires)
        else:
            emit(role,"DESIGN_ROUTED","fixed_fixture_route_only",role.requires)
    emit(MONITOR,"DESIGN_ROUTED","terminal_fixture_summary",tuple(r.name for r in ROLES))
    result={"classification":"SYNTHETIC_ROUTING_REHEARSAL_ONLY","task":task,
            "events":events,"head":previous,
            "outcome":"ROUTE_BLOCKED" if scenario!="nominal" else "DESIGN_ROUTE_COMPLETE",
            "agent_implementations_invoked":0,"model_calls":0,"economic_evaluations":0,
            "real_orders":0,"holdout_accessed":False,"production_admission":False,
            "promotion":"BLOCKED"}
    return dict(result,sha256=digest(result))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--scenario",choices=SCENARIOS)
    args=p.parse_args()
    print(canonical(architecture() if args.scenario is None else rehearse(args.scenario)))

if __name__=="__main__":main()
