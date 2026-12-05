"""Offline historical paper-plumbing replay; no strategy selection or deployment."""
from decimal import Decimal as D,Context,localcontext,ROUND_DOWN
from pathlib import Path
from .paper_execution import Policy
from .paper_journal import Journal
from .research_data import pins,replay
from .experiment_registry import digest

def run_replay(root,symbol,interval,start,end,path):
    selection=pins(root,symbol,interval,start,end)
    bars=tuple(replay(root,symbol,interval,selection))
    if len(bars)<30: raise ValueError("require at least 30 bars")
    j=Journal(path,Policy(symbol=symbol,interval=interval))
    if j.inspect()["events"]: raise ValueError("fresh replay journal required")
    # Fixed plumbing exercise; one predetermined buy, later exit. Not optimized.
    with localcontext(Context(prec=60)):
        qty=(D(200)/bars[0].close).quantize(D(".00000001"),rounding=ROUND_DOWN)
    if qty<=0: raise ValueError("invalid test quantity")
    for i,b in enumerate(bars):
        command={"type":"bar","symbol":symbol,"interval":interval,"open_time":b.open_time.isoformat(),
                 **{k:format(getattr(b,k),"f") for k in ("open","high","low","close","volume")}}
        result=j.apply("bar-"+str(i),command)
        if i==0:
            j.apply("buy",{"type":"submit","side":"BUY","quantity":format(qty,"f"),"limit":None})
        if i==24:
            state=result["state"]
            if state["order"] and state["order"]["status"] in ("ACCEPTED","PARTIAL"):
                j.apply("cancel-buy",{"type":"cancel","order_id":"buy"})
            if D(state["quantity"])>0:
                j.apply("sell",{"type":"submit","side":"SELL","quantity":state["quantity"],"limit":None})
    report=j.inspect()
    # Reopen and independently reconstruct the same receipt chain.
    if Journal(path,Policy(symbol=symbol,interval=interval)).inspect()!=report:
        raise ValueError("journal restart mismatch")
    if len(report["fills"])<2 or D(report["state"]["quantity"])!=0:
        raise ValueError("paper plumbing did not complete round trip")
    return {"status":"OFFLINE_PAPER_PLUMBING_ONLY","symbol":symbol,"bars":len(bars),
            "source_pins":selection,"events":report["events"],"fills":len(report["fills"]),
            "journal_head":report["head"],"report_sha256":digest(report),
            "real_orders":0,"promotion":"BLOCKED"}
