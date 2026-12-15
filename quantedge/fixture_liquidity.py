"""Abstract integer accounting and liquidity constraints, not an economic simulation."""
from .experiment_registry import digest
from .point_in_time_fixture import AUTHORITY
from .prospective_execution import contract

BASIS=10000
LOT=2
TICK=5
MIN_NOTIONAL=100
MAX=1000000
POLICIES=("ALL_OR_NONE","PARTIAL")
COST_LEVELS=(10,20,40)

def integer(v,low=0,high=MAX):
    if type(v) is not int or not low<=v<=high:raise ValueError("bounded abstract integer required")

def seal(body):return dict(body,sha256=digest(body))

def policy():
    return seal({"classification":"ABSTRACT_LIQUIDITY_ACCOUNTING_ONLY",
                 "reference_contract_sha256":contract()["sha256"],"lot_units":LOT,"tick_units":TICK,
                 "minimum_notional_units":MIN_NOTIONAL,"cost_bps":list(COST_LEVELS),
                 "cost_definition":"ALL_IN_ONE_WAY_COST_ON_ACTUAL_ABSTRACT_NOTIONAL",
                 "liquidity":"FIXED_DEPTH_AND_PARTICIPATION_LIMIT",
                 "remainder":"CANCEL_NO_RETRY","fill_created":False,**AUTHORITY})

def fee(notional,bps):
    return (notional*bps+BASIS-1)//BASIS

def depth_levels(levels,side):
    if type(levels) is not tuple or not 1<=len(levels)<=4:raise ValueError("bounded depth fixture required")
    previous=None
    for row in levels:
        if type(row) is not tuple or len(row)!=2:raise ValueError("depth pair required")
        unit,qty=row
        integer(unit,1,1000);integer(qty,0,1000)
        if unit%TICK or qty%LOT:raise ValueError("depth violates fixture precision")
        if previous is not None and not (unit>previous if side=="BUY" else unit<previous):
            raise ValueError("unordered or duplicate depth")
        previous=unit

def consume(levels,qty):
    remaining=qty;parts=[]
    for unit,available in levels:
        take=min(remaining,available)
        if take:parts.append({"unit_value":unit,"quantity":take,"notional":unit*take})
        remaining-=take
        if not remaining:break
    if remaining:raise ValueError("quantity exceeds depth")
    return parts,sum(p["notional"] for p in parts)

def review(*,side,cash,held,requested,levels,participation_bps,cost_bps,
           decision_hour,due_hour,observed_hour,mode):
    if type(side) is not str or side not in ("BUY","SELL"):raise ValueError("invalid side")
    if type(mode) is not str or mode not in POLICIES:raise ValueError("invalid remainder policy")
    for v in (cash,held):integer(v)
    integer(requested,1,1000);integer(participation_bps,1,BASIS)
    integer(decision_hour,0,99);integer(due_hour,1,100);integer(observed_hour,0,100)
    if type(cost_bps) is not int or cost_bps not in COST_LEVELS:raise ValueError("unreviewed cost level")
    depth_levels(levels,side)
    reasons=[]
    if requested%LOT:reasons.append("INVALID_LOT")
    if due_hour!=decision_hour+1:reasons.append("BOUNDARY_MISMATCH")
    if observed_hour!=due_hour:reasons.append("STALE_OR_FUTURE_DEPTH")
    depth=sum(q for _,q in levels)
    cap=(depth*participation_bps//BASIS//LOT)*LOT
    qty=min(requested//LOT*LOT,cap)
    if side=="SELL":qty=min(qty,held//LOT*LOT)
    else:
        # Monotonic integer affordability including the all-in cost, on
        # actual consumed depth. No floating point or post-hoc fee deduction.
        lo,hi=0,qty//LOT
        while lo<hi:
            mid=(lo+hi+1)//2
            _,n=consume(levels,mid*LOT)
            if n+fee(n,cost_bps)<=cash:lo=mid
            else:hi=mid-1
        qty=lo*LOT
    if mode=="ALL_OR_NONE" and qty!=requested:reasons.append("FULL_QUANTITY_UNAVAILABLE")
    if not qty:reasons.append("NO_ELIGIBLE_QUANTITY")
    parts,n=consume(levels,qty)
    if n<MIN_NOTIONAL:reasons.append("BELOW_MINIMUM_NOTIONAL")
    if reasons:qty=0;parts=[];n=0
    cost=fee(n,cost_bps)
    after_cash=cash-n-cost if side=="BUY" else cash+n-cost
    after_held=held+qty if side=="BUY" else held-qty
    if after_cash<0 or after_held<0 or sum(x["quantity"] for x in parts)!=qty:
        raise RuntimeError("abstract resource conservation failed")
    if (after_cash-cash)!=(-n-cost if side=="BUY" else n-cost):
        raise RuntimeError("cost accounting mismatch")
    return seal({"classification":"ABSTRACT_LIQUIDITY_ACCOUNTING_ONLY","policy_sha256":policy()["sha256"],
                 "side":side,"mode":mode,"decision_hour":decision_hour,"due_hour":due_hour,
                 "observed_hour":observed_hour,"levels":[list(x) for x in levels],
                 "participation_bps":participation_bps,"capacity_units":cap,"requested_units":requested,
                 "accepted_units":qty,"cancelled_units":requested-qty,"parts":parts,
                 "abstract_notional":n,"cost_bps":cost_bps,"abstract_cost":cost,
                 "before":{"cash":cash,"held":held},"after":{"cash":after_cash,"held":after_held},
                 "status":"BLOCKED" if reasons else "PARTIAL" if qty<requested else "ACCEPTED",
                 "reasons":reasons,"fill_created":False,"execution_authorized":False,**AUTHORITY})

def qualification():
    base={"side":"BUY","cash":1000,"held":0,"requested":8,"levels":((100,4),(105,6)),
          "participation_bps":10000,"cost_bps":40,"decision_hour":5,"due_hour":6,
          "observed_hour":6,"mode":"ALL_OR_NONE"}
    cases=(("nominal",{}),("partial_depth",{"participation_bps":5000,"mode":"PARTIAL"}),
           ("full_depth_denied",{"participation_bps":5000}),("cash_partial",{"cash":405,"mode":"PARTIAL"}),
           ("stale",{"observed_hour":5}),("future",{"observed_hour":7}),
           ("same_boundary",{"due_hour":5,"observed_hour":5}),("lot",{"requested":7}),
           ("sell",{"side":"SELL","held":8,"cash":0,"levels":((105,4),(100,6))}),
           ("oversell",{"side":"SELL","held":2,"cash":0,"levels":((105,4),(100,6))}),
           ("minimum",{"requested":2,"levels":((5,2),)}))
    return seal({"classification":"ABSTRACT_LIQUIDITY_QUALIFICATION_ONLY",
                 "cases":[{"case":name,"result":review(**(base|changes))} for name,changes in cases],
                 "fill_created":False,"returns_computed":False,**AUTHORITY})
