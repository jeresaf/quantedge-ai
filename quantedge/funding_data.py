"""Read-only settled USD-M funding archive candidate; no futures execution."""
from dataclasses import dataclass
from datetime import date,datetime,timedelta
from decimal import Decimal as D,Context,localcontext
from hashlib import sha256
from io import BytesIO,TextIOWrapper
from zipfile import ZipFile,BadZipFile
from pathlib import Path
import csv
import re
import os
import tempfile
from .market_data import ASSETS,HOST,UTC,EPOCH,_checksum,_get,_integer,Candle
from .monthly_data import next_month,read_file
from .experiment_registry import canonical,digest

MAX_WIRE=1024*1024
LAG=timedelta(hours=1)
MAX_AGE=timedelta(hours=13)

@dataclass(frozen=True)
class FundingMonth:
    symbol:str
    day:date
    def __post_init__(self):
        if self.symbol not in ASSETS or type(self.day) is not date or self.day.day!=1 or self.day<date(2020,1,1):
            raise ValueError("unsupported funding archive")
    @property
    def filename(self): return f"{self.symbol}-fundingRate-{self.day:%Y-%m}.zip"
    @property
    def url(self): return f"{HOST}/data/futures/um/monthly/fundingRate/{self.symbol}/{self.filename}"

@dataclass(frozen=True)
class Funding:
    symbol:str
    event_time:datetime
    interval_hours:int
    rate:D
    @property
    def assumed_available_at(self): return self.event_time+LAG
    def record(self):
        return {"symbol":self.symbol,"event_time":self.event_time.isoformat(),"interval_hours":self.interval_hours,
                "settled_rate":str(self.rate),"assumed_available_at":self.assumed_available_at.isoformat()}

def parse(spec,payload,checksum):
    if len(payload)>MAX_WIRE or sha256(payload).hexdigest()!=_checksum(checksum,spec.filename):
        raise ValueError("funding digest mismatch")
    start=datetime.combine(spec.day,datetime.min.time(),tzinfo=UTC)
    end=datetime.combine(next_month(spec.day),datetime.min.time(),tzinfo=UTC)
    rows=[]
    try:
        with ZipFile(BytesIO(payload)) as z:
            members=z.infolist()
            if len(members)!=1 or members[0].filename!=spec.filename[:-4]+".csv" or members[0].file_size>MAX_WIRE:
                raise ValueError("unexpected funding archive member")
            with z.open(members[0]) as f,TextIOWrapper(f,encoding="ascii",newline="") as stream:
                reader=csv.reader(stream)
                if next(reader,None)!=["calc_time","funding_interval_hours","last_funding_rate"]:
                    raise ValueError("unexpected funding schema")
                for row in reader:
                    if len(row)!=3 or len(rows)>=1000: raise ValueError("invalid funding row count")
                    t=EPOCH+timedelta(milliseconds=_integer(row[0]))
                    hours=_integer(row[1])
                    if not start<=t<end or (rows and t<=rows[-1].event_time) or hours not in (1,2,4,8):
                        raise ValueError("funding event time or interval invalid")
                    # Scientific notation appears in provider CSV. Accept it
                    # only with bounded exponent, scale and numeric magnitude.
                    match=re.fullmatch(r"-?[0-9]+(?:\.[0-9]+)?(?:[eE]([+-]?[0-9]{1,2}))?",row[2])
                    if len(row[2])>40 or not match or (match[1] is not None and not -18<=int(match[1])<=18):
                        raise ValueError(f"{spec.filename}: invalid funding decimal at row {len(rows)+2}")
                    rate=D(row[2])
                    if not -18<=rate.as_tuple().exponent<=18 or abs(rate)>D(1):
                        raise ValueError("funding rate outside scale or magnitude bound")
                    rows.append(Funding(spec.symbol,t,hours,rate))
    except (BadZipFile,UnicodeError,csv.Error,OverflowError,RuntimeError,NotImplementedError) as exc:
        raise ValueError("unreadable funding archive") from exc
    if not rows: raise ValueError("empty funding archive")
    return tuple(rows)

def manifest(spec,payload,checksum):
    rows=parse(spec,payload,checksum)
    gaps=[(b.event_time-a.event_time).total_seconds() for a,b in zip(rows,rows[1:])]
    return {"schema":"funding-v1","symbol":spec.symbol,"month":spec.day.isoformat(),"url":spec.url,
            "raw_sha256":sha256(payload).hexdigest(),"checksum_sha256":sha256(checksum).hexdigest(),
            "rows_sha256":digest([r.record() for r in rows]),"rows":len(rows),
            "first_event":rows[0].event_time.isoformat(),"last_event":rows[-1].event_time.isoformat(),
            "maximum_observed_gap_seconds":max(gaps,default=None),
            "coverage":"OBSERVED_EVENTS_ONLY_NOT_SCHEDULE_VERIFIED",
            "availability":"ASSUMED_EVENT_PLUS_ONE_HOUR_NOT_OBSERVED_RECEIPT"}

def verify(root,spec,identity):
    from .admission import protect_dates
    protect_dates(spec.day,next_month(spec.day)-timedelta(days=1))
    if not isinstance(identity,str) or not re.fullmatch("[0-9a-f]{64}",identity): raise ValueError("invalid funding identity")
    path=Path(root)/identity
    if path.is_symlink() or not path.is_dir(): raise ValueError("missing funding artifact")
    raw=read_file(path/"source.zip",MAX_WIRE);check=read_file(path/"source.CHECKSUM",4096)
    m=manifest(spec,raw,check)
    if digest(m)!=identity or read_file(path/"manifest.json",16384)!=(canonical(dict(m,dataset_id=identity))+"\n").encode():
        raise ValueError("funding custody mismatch")
    return parse(spec,raw,check)

def acquire(root,spec,fetch=_get):
    from .admission import protect_dates
    protect_dates(spec.day,next_month(spec.day)-timedelta(days=1))
    if next_month(spec.day)>datetime.now(UTC).date(): raise ValueError("incomplete funding month")
    check=fetch(spec.url+".CHECKSUM",4096);raw=fetch(spec.url,MAX_WIRE)
    m=manifest(spec,raw,check);identity=digest(m)
    root=Path(root);root.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root) as t:
        stage=Path(t)/"artifact";stage.mkdir()
        for name,data in (("source.zip",raw),("source.CHECKSUM",check),("manifest.json",(canonical(dict(m,dataset_id=identity))+"\n").encode())):
            (stage/name).write_bytes(data)
        try: os.rename(stage,root/identity)
        except OSError: verify(root,spec,identity)
    return identity,m

def features(candles,events):
    """As-of join with bounded age; taker imbalance uses only completed spot candles.
    Settlement publication latency is unknown; outputs cannot support confirmation.
    """
    rows=tuple(events)
    if not rows or any(not isinstance(r,Funding) or r.symbol!=rows[0].symbol or r.event_time.utcoffset()!=timedelta(0)
                       or not isinstance(r.rate,D) or not r.rate.is_finite() for r in rows):
        raise ValueError("invalid funding events")
    if any(b.event_time<=a.event_time for a,b in zip(rows,rows[1:])): raise ValueError("unordered funding events")
    i=0;latest=None;previous=None
    for b in candles:
        if (not isinstance(b,Candle) or b.instrument!="binance:spot:"+rows[0].symbol or b.interval!="1h"
            or b.open_time.utcoffset()!=timedelta(0) or b.end_time!=b.open_time+timedelta(hours=1)
            or (previous is not None and b.open_time!=previous)
            or any(not isinstance(x,D) or not x.is_finite() for x in (b.volume,b.taker_base_volume))
            or not 0<=b.taker_base_volume<=b.volume):
            raise ValueError("invalid spot feature candle")
        previous=b.end_time
        while i<len(rows) and rows[i].assumed_available_at<=b.end_time:
            latest=rows[i];i+=1
        age=None if latest is None else b.end_time-latest.event_time
        usable=latest is not None and age<=min(MAX_AGE,timedelta(hours=latest.interval_hours)+LAG+timedelta(minutes=5))
        with localcontext(Context(prec=40)):
            imbalance=(2*b.taker_base_volume/b.volume-1) if b.volume else None
        yield {"available_at":b.end_time.isoformat(),"taker_base_imbalance":imbalance,
               "funding_rate":latest.rate if usable else None,
               "funding_event_time":latest.event_time.isoformat() if usable else None,
               "funding_age_seconds":age.total_seconds() if usable else None,
               "classification":"EXPLORATORY_ASSUMED_AVAILABILITY"}
