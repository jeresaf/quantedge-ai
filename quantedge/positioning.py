"""Historical USD-M metrics source adapter; no derivatives trading.

Archive timestamp labels and contract units are not independently verified.
Only the already examined pre-2025 source era is enabled.
"""
from dataclasses import dataclass
from datetime import date,datetime,timedelta
from decimal import Decimal as D,Context,localcontext
from hashlib import sha256
from io import BytesIO,TextIOWrapper
from pathlib import Path
from zipfile import ZipFile,BadZipFile
import csv
import re
import os
import tempfile
from .market_data import ASSETS,HOST,UTC,_checksum,_get
from .monthly_data import read_file
from .admission import protect_dates
from .experiment_registry import canonical,digest
from .multiframe import checked

LIMIT=1024*1024
HEADER=("create_time","symbol","sum_open_interest","sum_open_interest_value",
        "count_toptrader_long_short_ratio","sum_toptrader_long_short_ratio",
        "count_long_short_ratio","sum_taker_long_short_vol_ratio")
LAG=timedelta(hours=1)
AGE=timedelta(minutes=65)

@dataclass(frozen=True)
class MetricsDay:
    symbol:str
    day:date
    def __post_init__(self):
        if type(self.day) is not date or self.symbol not in ASSETS:
            raise ValueError("invalid metrics scope")
        protect_dates(self.day,self.day)
        if not date(2021,1,1)<=self.day<=date(2024,12,31):
            raise ValueError("metrics archive era not qualified")
    @property
    def filename(self): return f"{self.symbol}-metrics-{self.day.isoformat()}.zip"
    @property
    def url(self): return f"{HOST}/data/futures/um/daily/metrics/{self.symbol}/{self.filename}"

@dataclass(frozen=True)
class Positioning:
    symbol:str
    label_time:datetime
    quantity:D|None
    value:D|None
    @property
    def assumed_available_at(self): return self.label_time+LAG
    def record(self):
        return {"symbol":self.symbol,"label_time":self.label_time.isoformat(),
                "assumed_available_at":self.assumed_available_at.isoformat(),
                "reported_open_interest":self.quantity,"reported_open_interest_value":self.value}

def numeric(s):
    if s=="": return None
    if len(s)>64 or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]{1,2})?",s):
        raise ValueError("invalid metrics number")
    d=D(s)
    if not -18<=d.as_tuple().exponent<=18 or not 0<=d<=D("1e18"):
        raise ValueError("metrics number outside bounds")
    return d

def _source_rows(spec,raw,checksum):
    if type(spec) is not MetricsDay or len(raw)>LIMIT or sha256(raw).hexdigest()!=_checksum(checksum,spec.filename):
        raise ValueError("metrics checksum or scope mismatch")
    start=datetime.combine(spec.day,datetime.min.time(),tzinfo=UTC);end=start+timedelta(days=1)
    out=[]
    try:
        with ZipFile(BytesIO(raw)) as z:
            members=z.infolist()
            if len(members)!=1 or members[0].filename!=spec.filename[:-4]+".csv" or members[0].file_size>LIMIT:
                raise ValueError("invalid metrics archive member")
            with z.open(members[0]) as f,TextIOWrapper(f,encoding="ascii",newline="") as stream:
                reader=csv.reader(stream)
                if tuple(next(reader,()))!=HEADER: raise ValueError("unexpected metrics schema")
                for r in reader:
                    if len(r)!=len(HEADER) or len(out)>=289 or r[1]!=spec.symbol:
                        raise ValueError("invalid metrics row")
                    t=datetime.strptime(r[0],"%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
                    if t.strftime("%Y-%m-%d %H:%M:%S")!=r[0] or not start<=t<=end or t.minute%5 or t.second:
                        raise ValueError(f"{spec.filename}: row {len(out)+2}, invalid label {r[0]!r}; preceding label {out[-1].label_time.isoformat() if out else None}")
                    q,v,*_=map(numeric,r[2:])
                    out.append(Positioning(spec.symbol,t,q,v))
    except (BadZipFile,UnicodeError,csv.Error,RuntimeError,NotImplementedError) as e:
        raise ValueError("unreadable metrics archive") from e
    if not out: raise ValueError("empty metrics archive")
    return tuple(out)

def ordered(rows):
    result=tuple(sorted(rows,key=lambda r:r.label_time))
    for a,b in zip(result,result[1:]):
        if a.label_time==b.label_time:
            raise ValueError(f"duplicate metrics label {a.label_time.isoformat()}")
    return result

def parse(spec,raw,checksum):
    return ordered(_source_rows(spec,raw,checksum))

def describe(spec,raw,checksum):
    source=_source_rows(spec,raw,checksum);rows=ordered(source)
    inversions=sum(a.label_time>b.label_time for a,b in zip(source,source[1:]))
    return {"schema":"positioning-v1","symbol":spec.symbol,"day":spec.day.isoformat(),"url":spec.url,
            "raw_sha256":sha256(raw).hexdigest(),"checksum_sha256":sha256(checksum).hexdigest(),
            "rows_sha256":digest([r.record() for r in rows]),"rows":len(rows),
            "source_order_sha256":digest([r.record() for r in source]),"backward_label_steps":inversions,
            "source_order":"CANONICALLY_SORTED_UNIQUE_LABELS" if inversions else "ALREADY_SORTED",
            "strict_source_order":"BLOCKED" if inversions else "PASS",
            "first_label":rows[0].label_time.isoformat(),"last_label":rows[-1].label_time.isoformat(),
            "missing_quantity":sum(r.quantity is None for r in rows),"missing_value":sum(r.value is None for r in rows),
            "internal_missing_5m_slots":sum(int((b.label_time-a.label_time).total_seconds())//300-1 for a,b in zip(rows,rows[1:])),
            "availability":"ASSUMED_LABEL_PLUS_ONE_HOUR","units":"UNVERIFIED_REPORTED_FIELDS",
            "qualification":"SOURCE_STRUCTURE_ONLY"}

def verify(root,spec,identity):
    if not isinstance(identity,str) or not re.fullmatch("[0-9a-f]{64}",identity): raise ValueError("invalid metrics identity")
    p=Path(root)/identity
    if p.is_symlink() or not p.is_dir(): raise ValueError("missing metrics artifact")
    raw=read_file(p/"source.zip",LIMIT);c=read_file(p/"source.CHECKSUM",4096)
    m=describe(spec,raw,c)
    if digest(m)!=identity or read_file(p/"manifest.json",16384)!=(canonical(dict(m,dataset_id=identity))+"\n").encode():
        raise ValueError("metrics custody mismatch")
    return parse(spec,raw,c)

def acquire(root,spec,fetch=_get):
    if type(spec) is not MetricsDay: raise ValueError("invalid metrics scope")
    c=fetch(spec.url+".CHECKSUM",4096);raw=fetch(spec.url,LIMIT)
    m=describe(spec,raw,c);identity=digest(m)
    root=Path(root);root.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root) as t:
        p=Path(t)/"artifact";p.mkdir()
        for name,data in (("source.zip",raw),("source.CHECKSUM",c),("manifest.json",(canonical(dict(m,dataset_id=identity))+"\n").encode())):
            (p/name).write_bytes(data)
        try: os.rename(p,root/identity)
        except OSError: verify(root,spec,identity)
    return identity,m

def features(bars,events):
    bars=checked(bars);rows=tuple(events);symbol=bars[0].instrument.split(":")[-1]
    if not rows or len(rows)>100000: raise ValueError("bounded metrics observations required")
    previous=None
    for r in rows:
        if type(r) is not Positioning or r.symbol!=symbol or r.label_time.utcoffset()!=timedelta(0) or r.label_time.minute%5 or r.label_time.second or r.label_time.microsecond:
            raise ValueError("invalid positioning identity")
        if not date(2021,1,1)<=r.label_time.date()<=date(2025,1,1): raise ValueError("metrics era not qualified")
        if previous is not None and r.label_time<=previous: raise ValueError("overlapping or unordered metrics labels")
        if any(x is not None and (not isinstance(x,D) or not x.is_finite() or not 0<=x<=D("1e18")) for x in (r.quantity,r.value)):
            raise ValueError("invalid positioning values")
        previous=r.label_time
    i=0;latest=None;known={}
    for b in bars:
        while i<len(rows) and rows[i].assumed_available_at<=b.end_time:
            latest=rows[i];known[latest.label_time]=latest;i+=1
        usable=latest is not None and b.end_time-latest.label_time<=AGE
        q=latest.quantity if usable else None
        v=latest.value if usable else None
        prior=known.get(latest.label_time-LAG) if usable else None
        with localcontext(Context(prec=40)):
            change=q/prior.quantity-1 if q is not None and prior is not None and prior.quantity is not None and prior.quantity>0 else None
        yield {"available_at":b.end_time.isoformat(),"label_time":latest.label_time.isoformat() if usable else None,
               "reported_open_interest":q,"reported_open_interest_value":v,"reported_quantity_change_1h":change,
               "classification":"ASSUMED_AVAILABILITY_UNVERIFIED_UNITS"}
