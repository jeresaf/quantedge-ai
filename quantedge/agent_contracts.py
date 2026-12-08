"""Strict, provider-neutral research proposal boundary. No model tool execution."""
from dataclasses import dataclass,replace,asdict
from decimal import Decimal as D,InvalidOperation
from typing import Protocol
import json
import re
from .research_lab import Hypothesis
from .campaign import Plan
from .experiment_registry import digest,canonical
from .market_data import INTERVALS
from .validation import folds

MAX_OUTPUT=16384
MAX_REQUEST=131072
FAMILIES=("trend","mean_reversion","breakout")
ROLES=("SCOUT","ARCHITECT","QUANT","SKEPTIC","BUILDER","RISK_GUARDIAN")
CAPABILITIES={"SCOUT":("propose",),"ARCHITECT":("compile",),"QUANT":("evaluate",),
              "SKEPTIC":("review",),"BUILDER":("package",),"RISK_GUARDIAN":("check",)}

def authorize(role,action):
    if action not in CAPABILITIES.get(role,()):
        raise PermissionError("research capability denied")

def strict(obj,keys):
    if type(obj) is not dict or set(obj)!=set(keys): raise ValueError("unexpected proposal fields")

def unique(items):
    result={}
    for k,v in items:
        if k in result: raise ValueError("duplicate JSON key")
        result[k]=v
    return result

def parse(raw,limit=MAX_OUTPUT):
    if not isinstance(raw,str) or len(raw.encode("utf-8"))>limit: raise ValueError("invalid provider output size")
    try:
        return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda x:(_ for _ in ()).throw(ValueError("nonfinite JSON")))
    except (RecursionError,UnicodeError) as e: raise ValueError("invalid JSON") from e

@dataclass(frozen=True)
class Source:
    source_id:str
    title:str
    text:str
    def __post_init__(self):
        if not isinstance(self.source_id,str) or not re.fullmatch("[a-z0-9_-]{1,64}",self.source_id):
            raise ValueError("invalid source ID")
        if not isinstance(self.title,str) or not 1<=len(self.title)<=200 or not isinstance(self.text,str) or not 1<=len(self.text.encode("utf-8"))<=8192:
            raise ValueError("invalid source")
    def record(self):
        r=asdict(self);r["sha256"]=digest(r)
        return r

@dataclass(frozen=True)
class Proposal:
    family:str
    window:int
    threshold:D
    rationale:str
    falsifier:str
    source_ids:tuple
    def hypothesis(self):
        return Hypothesis(self.family,self.window,self.threshold)

class Provider(Protocol):
    def propose(self, request: str) -> str: ...

def proposals(raw,sources,allowed):
    obj=parse(raw);strict(obj,("proposals",))
    rows=obj["proposals"]
    if type(rows) is not list or not 1<=len(rows)<=min(50,len(allowed)):
        raise ValueError("invalid proposal count")
    ids={s.source_id for s in sources}
    result=[];seen=set()
    for row in rows:
        strict(row,("family","window","threshold","rationale","falsifier","source_ids"))
        if not isinstance(row["threshold"],str) or not re.fullmatch(r"0\.[0-9]{1,8}",row["threshold"]):
            raise ValueError("threshold must be a bounded decimal string")
        h=Hypothesis(row["family"],row["window"],D(row["threshold"]))
        if h not in allowed: raise PermissionError("candidate outside operator allowlist")
        key=(h.family,h.window,h.threshold if h.family=="mean_reversion" else None)
        if key in seen: raise ValueError("duplicate effective hypothesis")
        seen.add(key)
        for field in ("rationale","falsifier"):
            if not isinstance(row[field],str) or not 1<=len(row[field].strip())<=500:
                raise ValueError("missing or oversized research explanation")
        refs=row["source_ids"]
        if type(refs) is not list or not 1<=len(refs)<=8 or any(not isinstance(x,str) or x not in ids for x in refs) or len(set(refs))!=len(refs):
            raise ValueError("unknown or duplicate source")
        result.append(Proposal(h.family,h.window,h.threshold,row["rationale"],row["falsifier"],tuple(refs)))
    return tuple(result)

def compile_plan(template,items):
    authorize("ARCHITECT","compile")
    if not isinstance(template,Plan): raise ValueError("operator Plan required")
    if not items or any(not isinstance(p,Proposal) or p.hypothesis() not in template.candidates for p in items):
        raise PermissionError("invalid candidate")
    result=replace(template,candidates=tuple(p.hypothesis() for p in items))
    bars=((result.end-result.start).days+1)*86400//INTERVALS[result.interval]
    count=len(folds(bars,result.train,result.test,result.embargo))*(len(items)+2)
    if count>result.budget: raise ValueError("operator budget too small")
    return result

class FixtureProvider:
    """Deterministic offline contract fixture, not an AI model."""
    def propose(self,request):
        data=parse(request,MAX_REQUEST)
        return canonical({"proposals":[dict(h,rationale="Test the registered price-pattern hypothesis.",
                          falsifier="Reject if later net returns or cost stress fail.",
                          source_ids=[data["sources"][0]["source_id"]]) for h in data["allowed_candidates"]]})
