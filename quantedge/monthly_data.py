"""Monthly public spot archives: strict coverage and retained original provenance."""
from dataclasses import dataclass
from datetime import date,datetime,timedelta
from hashlib import sha256
from pathlib import Path
from contextlib import closing
import sqlite3
import tempfile
import json
import os
import re
import argparse
from .market_data import ArchiveSpec,HOST,UTC,MAX_BYTES,_get,_parse_span
from .experiment_registry import canonical,digest
from .bulk_data import acquire
from urllib.error import HTTPError
import time

def next_month(d):
    return date(d.year+(d.month==12),1 if d.month==12 else d.month+1,1)

@dataclass(frozen=True)
class Month:
    symbol:str
    interval:str
    day:date
    def __post_init__(self):
        ArchiveSpec(self.symbol,self.interval,self.day)
        if self.day.day!=1 or self.interval not in ("15m","1h","4h","1d"):
            raise ValueError("unsupported monthly interval or start")
    @property
    def filename(self): return f"{self.symbol}-{self.interval}-{self.day:%Y-%m}.zip"
    @property
    def url(self): return f"{HOST}/data/spot/monthly/klines/{self.symbol}/{self.interval}/{self.filename}"
    @property
    def unit(self): return ArchiveSpec(self.symbol,self.interval,self.day).unit
    @property
    def days(self): return (next_month(self.day)-self.day).days

def download_month(spec,fetch=_get):
    from .admission import protect_dates
    protect_dates(spec.day,next_month(spec.day)-timedelta(days=1))
    if next_month(spec.day)>datetime.now(UTC).date(): raise ValueError("incomplete calendar month")
    checksum=fetch(spec.url+".CHECKSUM",4096)
    return fetch(spec.url,MAX_BYTES),checksum

def describe(spec,payload,checksum):
    rows=_parse_span(spec,payload,checksum,spec.days)
    normalized=sha256()
    for b in rows: normalized.update((canonical(b.record())+"\n").encode())
    manifest={"schema":"monthly-v1","symbol":spec.symbol,"interval":spec.interval,"month":spec.day.isoformat(),
              "url":spec.url,"raw_sha256":sha256(payload).hexdigest(),"checksum_sha256":sha256(checksum).hexdigest(),
              "normalized_sha256":normalized.hexdigest(),"rows":len(rows),"start":rows[0].open_time.isoformat(),
              "end":rows[-1].end_time.isoformat(),"unit":"ms" if spec.unit==1000 else "us",
              "qualification":"STRUCTURAL_ONLY","availability":"THEORETICAL_BAR_END_ONLY"}
    return manifest,rows

def read_file(path,limit):
    if path.is_symlink() or not path.is_file(): raise ValueError("unsafe monthly custody file")
    with path.open("rb") as f: data=f.read(limit+1)
    if len(data)>limit: raise ValueError("oversized monthly custody file")
    return data

def verify(root,spec,identity):
    from .admission import protect_dates
    protect_dates(spec.day,next_month(spec.day)-timedelta(days=1))
    if not isinstance(identity,str) or not re.fullmatch("[0-9a-f]{64}",identity): raise ValueError("invalid monthly identity")
    p=Path(root)/identity
    if p.is_symlink() or not p.is_dir(): raise ValueError("monthly dataset absent")
    raw=read_file(p/"source.zip",MAX_BYTES);check=read_file(p/"source.CHECKSUM",4096)
    manifest,rows=describe(spec,raw,check)
    if digest(manifest)!=identity or read_file(p/"manifest.json",16384)!=(canonical(dict(manifest,dataset_id=identity))+"\n").encode():
        raise ValueError("monthly custody mismatch")
    return rows

def retain(root,spec,raw,check):
    from .admission import protect_dates
    protect_dates(spec.day,next_month(spec.day)-timedelta(days=1))
    manifest,_=describe(spec,raw,check);identity=digest(manifest)
    root=Path(root);root.mkdir(parents=True,exist_ok=True);dest=root/identity
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        stage=Path(tmp)/"dataset";stage.mkdir()
        for name,data in (("source.zip",raw),("source.CHECKSUM",check),("manifest.json",(canonical(dict(manifest,dataset_id=identity))+"\n").encode())):
            (stage/name).write_bytes(data)
        try: os.rename(stage,dest)
        except OSError: verify(root,spec,identity)
    return identity

def months(symbol,interval,start,end):
    from .admission import protect_dates
    protect_dates(start,next_month(end)-timedelta(days=1))
    Month(symbol,interval,start);Month(symbol,interval,end)
    if start>end or next_month(end)>datetime.now(UTC).date(): raise ValueError("invalid monthly range")
    out=[];d=start
    while d<=end:
        if len(out)>=60: raise ValueError("monthly range exceeds 60 months")
        out.append(Month(symbol,interval,d));d=next_month(d)
    return tuple(out)

def collect(root,symbol,interval,start,end,*,fetch=download_month,sleep=time.sleep):
    specs=months(symbol,interval,start,end);root=Path(root);root.mkdir(parents=True,exist_ok=True)
    catalog=root/"monthly.sqlite3";out=[]
    if catalog.is_symlink(): raise ValueError("unsafe monthly catalog")
    with closing(sqlite3.connect(catalog,timeout=30)) as db,db:
        db.execute("CREATE TABLE IF NOT EXISTS monthly_pin(symbol TEXT, interval TEXT, month TEXT, identity TEXT NOT NULL, PRIMARY KEY(symbol,interval,month))")
    with closing(sqlite3.connect(catalog,timeout=30)) as db:
        for spec in specs:
            key=(symbol,interval,spec.day.isoformat())
            row=db.execute("SELECT identity FROM monthly_pin WHERE symbol=? AND interval=? AND month=?",key).fetchone()
            if row:
                identity=row[0];verify(root,spec,identity);status="REUSED_VERIFIED"
            else:
                raw,check=acquire(spec,fetch,3,sleep)
                identity=retain(root,spec,raw,check)
                with db:
                    db.execute("INSERT OR IGNORE INTO monthly_pin VALUES (?,?,?,?)",(*key,identity))
                    if db.execute("SELECT identity FROM monthly_pin WHERE symbol=? AND interval=? AND month=?",key).fetchone()!=(identity,):
                        raise ValueError("monthly pin conflict")
                status="ACQUIRED"
            out.append({"month":key[2],"dataset_id":identity,"status":status})
    return tuple(out)

def selection(root,symbol,interval,start,end):
    specs=months(symbol,interval,start,end);path=Path(root)/"monthly.sqlite3"
    if path.is_symlink() or not path.is_file(): raise ValueError("missing monthly catalog")
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as db,db:
        db.execute("BEGIN")
        out=[]
        for s in specs:
            row=db.execute("SELECT identity FROM monthly_pin WHERE symbol=? AND interval=? AND month=?",(symbol,interval,s.day.isoformat())).fetchone()
            if not row: raise ValueError("monthly range incomplete")
            out.append((s.day.isoformat(),row[0]))
    return tuple(out)

def replay(root,symbol,interval,pins):
    previous=None
    for day,identity in pins:
        spec=Month(symbol,interval,date.fromisoformat(day))
        for b in verify(root,spec,identity):
            if previous is not None and previous!=b.open_time: raise ValueError("monthly replay discontinuity")
            previous=b.end_time
            yield b

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("symbol");p.add_argument("interval")
    p.add_argument("start",type=date.fromisoformat);p.add_argument("end",type=date.fromisoformat)
    p.add_argument("--output",type=Path,default=Path("data/monthly"));p.add_argument("--download",action="store_true",required=True)
    a=p.parse_args();print(canonical(collect(a.output,a.symbol,a.interval,a.start,a.end)))
if __name__=="__main__": main()
