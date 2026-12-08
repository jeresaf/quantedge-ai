"""Verified historical range -> typed Parquet. Optional DuckDB adapter; research only."""
from datetime import date
from decimal import Decimal as D, Context, localcontext
from hashlib import sha256
from pathlib import Path
import argparse
import json
import os
import tempfile
from contextlib import closing

from .market_data import ASSETS,INTERVALS
from .research_data import pins,replay

NUMERIC=("open","high","low","close","volume","quote_volume","taker_base_volume","taker_quote_volume")
COLUMNS=("instrument","interval","open_time","end_time",*NUMERIC,"trades")
SCALE=D("0.000000000001")
VERSION="1.4.5"

def _engine():
    import duckdb
    if duckdb.__version__!=VERSION:
        raise ValueError("unqualified DuckDB version")
    return duckdb

def _digest(path):
    h=sha256()
    with path.open("rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""):
            h.update(b)
    return h.hexdigest()

def _json(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"))

def _numeric(value):
    with localcontext(Context(prec=80)):
        if not isinstance(value,D) or not value.is_finite() or abs(value)>=D(10)**26:
            raise ValueError("value exceeds DECIMAL(38,12)")
        rounded=value.quantize(SCALE)
        if value!=rounded:
            raise ValueError("non-exact DECIMAL(38,12) conversion")
        return rounded

def _row(b):
    if not 0<=b.trades<2**63:
        raise ValueError("trade count outside BIGINT")
    return (b.instrument,b.interval,b.open_time,b.end_time,*(_numeric(getattr(b,k)) for k in NUMERIC),b.trades)

def export(root,symbol,interval,start,end,output):
    duckdb=_engine()
    selection=pins(root,symbol,interval,start,end)
    output=Path(output);output.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output,prefix=".stage-") as temp:
        stage=Path(temp)/"artifact";stage.mkdir()
        file=stage/"candles.parquet"
        with closing(duckdb.connect(":memory:",config={"threads":"1","autoload_known_extensions":"false","autoinstall_known_extensions":"false"})) as db:
            db.execute("SET TimeZone='UTC'")
            fields="instrument VARCHAR, interval VARCHAR, open_time TIMESTAMPTZ, end_time TIMESTAMPTZ, "+", ".join('"'+k+'" DECIMAL(38,12)' for k in NUMERIC)+", trades BIGINT"
            db.execute("CREATE TABLE bars("+fields+")")
            placeholders=",".join(["?"]*len(COLUMNS))
            batch=[];count=0
            for b in replay(root,symbol,interval,selection):
                row=_row(b)
                # Pass exact decimal strings; DuckDB performs checked casts into the explicit schema.
                batch.append(tuple(str(x) if isinstance(x,D) else x for x in row))
                count+=1
                if len(batch)>=1000:
                    db.executemany("INSERT INTO bars VALUES ("+placeholders+")",batch);batch=[]
            if batch: db.executemany("INSERT INTO bars VALUES ("+placeholders+")",batch)
            if count!=len(selection)*86400//INTERVALS[interval]:
                raise ValueError("incomplete range")
            db.execute("COPY (SELECT * FROM bars ORDER BY open_time) TO ? (FORMAT PARQUET, COMPRESSION ZSTD)",[str(file)])
            cursor=db.execute("SELECT * FROM read_parquet(?) ORDER BY open_time",[str(file)])
            checked=0
            for b in replay(root,symbol,interval,selection):
                if cursor.fetchone()!=_row(b):
                    raise ValueError("Parquet round-trip mismatch")
                checked+=1
            if cursor.fetchone() is not None or checked!=count:
                raise ValueError("Parquet row count mismatch")
        manifest={"schema_version":1,"duckdb_version":VERSION,"instrument":symbol,"interval":interval,
                  "source_pins":selection,"rows":count,"numeric_type":"DECIMAL(38,12)",
                  "availability":"theoretical_bar_end_only","parquet_sha256":_digest(file),
                  "qualification":"STRUCTURAL_ONLY"}
        identity=sha256(_json(manifest).encode()).hexdigest()
        m=(_json(dict(manifest,artifact_id=identity))+"\n").encode()
        (stage/"manifest.json").write_bytes(m)
        target=output/identity
        try:
            os.rename(stage,target)
        except OSError:
            if (target.is_symlink() or not target.is_dir() or any((target/n).is_symlink() or not (target/n).is_file() for n in ("manifest.json","candles.parquet"))
                or (target/"manifest.json").read_bytes()!=m or _digest(target/"candles.parquet")!=manifest["parquet_sha256"]):
                raise ValueError("existing analytical artifact custody mismatch")
        return target

def summarize(path):
    duckdb=_engine()
    path=Path(path)
    if path.is_symlink() or not path.is_dir() or any((path/n).is_symlink() or not (path/n).is_file() for n in ("manifest.json","candles.parquet")):
        raise ValueError("unsafe analytical artifact")
    manifest=json.loads((path/"manifest.json").read_bytes())
    identity=manifest.pop("artifact_id")
    if identity!=path.name or sha256(_json(manifest).encode()).hexdigest()!=identity or _digest(path/"candles.parquet")!=manifest["parquet_sha256"]:
        raise ValueError("analytical artifact custody mismatch")
    with closing(duckdb.connect(":memory:",config={"autoload_known_extensions":"false","autoinstall_known_extensions":"false"})) as db:
        db.execute("SET TimeZone='UTC'")
        row=db.execute('SELECT count(*), min(open_time), max(end_time), min(low), max(high) FROM read_parquet(?)',[str(path/"candles.parquet")]).fetchone()
    if row[0]!=manifest["rows"]:
        raise ValueError("unexpected row count")
    return dict(zip(("rows","first_open","last_end","min_low","max_high"),row))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("symbol",choices=ASSETS);p.add_argument("interval",choices=INTERVALS)
    p.add_argument("start",type=date.fromisoformat);p.add_argument("end",type=date.fromisoformat)
    p.add_argument("--input",type=Path,default=Path("data/historical"));p.add_argument("--output",type=Path,default=Path("data/parquet"))
    a=p.parse_args()
    result=export(a.input,a.symbol,a.interval,a.start,a.end,a.output)
    print(json.dumps({"artifact":str(result),"summary":summarize(result)},default=str,sort_keys=True))
if __name__=="__main__":
    main()
