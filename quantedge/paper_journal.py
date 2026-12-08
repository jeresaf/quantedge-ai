"""Transactional paper-command journal with deterministic replay and idempotency.

This is trusted local SQLite storage, not externally authenticated or a live
broker reconciliation system. A bounded full replay verifies every command.
"""
from contextlib import closing
from pathlib import Path
import sqlite3
import json
from .paper_execution import Book,Policy
from .experiment_registry import canonical,digest

MAX_EVENTS=10000

class Journal:
    policy_type=Policy
    book_type=Book

    def __init__(self,path,policy):
        if not isinstance(policy,self.policy_type): raise ValueError("paper policy required")
        self.policy=policy;self.read_only=False;self.path=Path(path);self.path.parent.mkdir(parents=True,exist_ok=True)
        if self.path.is_symlink(): raise ValueError("unsafe journal")
        with closing(self.connect()) as db,db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS paper_policy(id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL, digest TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS paper_event(seq INTEGER PRIMARY KEY, command_id TEXT UNIQUE NOT NULL,
                    command TEXT NOT NULL, result TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL);
            """)
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO paper_policy VALUES (1,?,?)",(canonical(policy.record()),digest(policy.record())))
            self._policy(db)
    @classmethod
    def read_existing(cls,path,policy):
        """Open an existing journal without creating schema or enabling writes."""
        if not isinstance(policy,cls.policy_type): raise ValueError("paper policy required")
        path=Path(path)
        if path.is_symlink() or not path.is_file(): raise ValueError("existing journal required")
        obj=cls.__new__(cls);obj.path=path;obj.policy=policy;obj.read_only=True
        with closing(obj.connect()) as db,db:
            obj._policy(db)
        return obj
    def connect(self):
        if self.read_only:
            return sqlite3.connect(self.path.resolve().as_uri()+"?mode=ro",uri=True,timeout=30)
        return sqlite3.connect(self.path,timeout=30)
    def _policy(self,db):
        if db.execute("SELECT payload,digest FROM paper_policy WHERE id=1").fetchone()!=(canonical(self.policy.record()),digest(self.policy.record())):
            raise ValueError("paper policy custody mismatch")
    def _replay(self,db):
        self._policy(db);book=self.book_type(self.policy);prev=digest(self.policy.record());seen={}
        rows=db.execute("SELECT seq,command_id,command,result,previous,hash FROM paper_event ORDER BY seq").fetchall()
        if len(rows)>MAX_EVENTS: raise ValueError("journal exceeds replay budget")
        for i,(seq,cid,raw,output,previous,h) in enumerate(rows,1):
            cmd=json.loads(raw)
            if seq!=i or previous!=prev: raise ValueError("journal chain mismatch")
            result=book.apply(cmd,cid)
            event={"seq":seq,"command_id":cid,"command":cmd,"result":result,"previous":previous}
            if canonical(result)!=output or digest(event)!=h: raise ValueError("journal replay mismatch")
            seen[cid]=(raw,result);prev=h
        return book,prev,seen
    def apply(self,command_id,command):
        return self.apply_many([(command_id,command)])[0]
    def apply_many(self,commands,*,expected_head=None):
        """All-or-nothing bounded append; verify prior history once per batch."""
        if self.read_only: raise PermissionError("journal is read-only")
        if not isinstance(commands,(list,tuple)) or not 1<=len(commands)<=MAX_EVENTS:
            raise ValueError("invalid batch size")
        prepared=[]
        for item in commands:
            if not isinstance(item,(tuple,list)) or len(item)!=2 or not isinstance(item[0],str):
                raise ValueError("invalid command entry")
            cid,cmd=item
            raw=canonical(cmd)
            if len(raw.encode("utf-8"))>8192: raise ValueError("oversized command")
            prepared.append((cid,json.loads(raw),raw))
        with closing(self.connect()) as db,db:
            db.execute("BEGIN IMMEDIATE")
            book,prev,seen=self._replay(db)
            if expected_head is not None and expected_head!=prev:
                raise ValueError("journal head conflict")
            results=[]
            for cid,cmd,raw in prepared:
                if cid in seen:
                    old,result=seen[cid]
                    if old!=raw: raise ValueError("idempotency conflict")
                    results.append(result);continue
                if len(seen)>=MAX_EVENTS: raise ValueError("journal event budget exhausted")
                seq=len(seen)+1
                result=book.apply(cmd,cid)
                event={"seq":seq,"command_id":cid,"command":cmd,"result":result,"previous":prev}
                h=digest(event)
                db.execute("INSERT INTO paper_event VALUES (?,?,?,?,?,?)",(seq,cid,raw,canonical(result),prev,h))
                seen[cid]=(raw,result);prev=h;results.append(result)
            return results
    def inspect(self):
        with closing(self.connect()) as db,db:
            db.execute("BEGIN")
            book,head,seen=self._replay(db)
            # Return the exact last replayed snapshot, including fixed decimal context.
            state=next(reversed(seen.values()))[1]["state"] if seen else book.snapshot()
            return {"state":state,"head":head,"events":len(seen),"fills":book.fills}
