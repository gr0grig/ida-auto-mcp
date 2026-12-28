"""Opt-in caching for complete, detached, generation-checked MCP read responses."""
from collections import Counter, OrderedDict
import hashlib
import json
import os
import shutil
import sqlite3
from contextlib import contextmanager
import threading
import time
import uuid

from . import read_generation
from .filelock import FileLock
from .reuse_store import digest, encode, root, transaction
from .vendor.zeromcp.jsonrpc import RequestCancelledError

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(scope TEXT PRIMARY KEY, policy BLOB, generation TEXT);
CREATE TABLE IF NOT EXISTS entries(
 key TEXT PRIMARY KEY, scope TEXT, created REAL, expires REAL, touched REAL,
 codec TEXT, checksum TEXT, size INTEGER, payload BLOB);
CREATE INDEX IF NOT EXISTS expires ON entries(expires);
CREATE INDEX IF NOT EXISTS eviction ON entries(touched);
CREATE TABLE IF NOT EXISTS leases(key TEXT PRIMARY KEY, owner TEXT, deadline REAL);
"""
DEFAULT = dict(enabled=False, verify=False, memory_mb=256, disk_mb=2048, ttl_sec=900, compress=True)
LIMIT = 8 << 20
GLOBAL = "*"
CONTROL = dict(name="cache_control",
               description="Local result cache. Disabled by default. Per-IDB settings inherit global defaults. "
               "Set disk_mb=0 for memory only. verify compares hits with live reads. Emergency stop clears all scopes.",
               inputSchema=dict(type="object",required=["action"],additionalProperties=False,properties={
                   "action":dict(type="string",enum=["status","configure","inherit","clear","invalidate","stats","verify","stop"]),
                   "scope":dict(type="string",enum=["global","database"]),
                   "instance_id":dict(type="string"),
                   **{k:dict(type="boolean" if isinstance(v,bool) else "integer") for k,v in DEFAULT.items()}}))


def _db(write=False):
    return transaction("reads",SCHEMA,write=write,timeout=.06)


@contextmanager
def _changing_policy():
    # Fence readers before changing SQLite, including on abrupt process death.
    marker = root()/"policy.epoch"
    with FileLock(str(marker)+".lock",timeout=1):
        marker.write_bytes(b"")
        with _db(True) as db:
            yield db
        marker.write_bytes(uuid.uuid4().hex.encode())


def _scope(info):
    return digest([os.path.normcase(os.path.abspath(info["idb_path"])),info.get("input_fingerprint")])


def _valid(data):
    if isinstance(data,list):
        return all(_valid(v) for v in data)
    if isinstance(data,dict):
        return (not any(data.get(k) for k in ("error","errors","truncated","partial","timed_out","cancelled",
                                               "unstable_functions","cache_id","_output_truncated","download_url"))
                and all(_valid(v) for v in data.values()))
    return True


def _cancel(event):
    if event is not None and event.is_set():
        raise RequestCancelledError("Request cancelled while reading cache")


def _codec(data, compress):
    if compress and len(data)>4096:
        try:
            import zstandard
            compressed = zstandard.ZstdCompressor(level=1).compress(data)
            if len(compressed)<len(data):
                return "zstd",compressed
        except ImportError:
            pass
    return "raw",data


def _decode(codec, data, size, checksum):
    if not 0<size<=LIMIT or len(data)>LIMIT:
        return None
    if codec=="zstd":
        try:
            import zstandard
            if zstandard.frame_content_size(data)!=size:
                return None
            data = zstandard.ZstdDecompressor().decompress(data,max_output_size=LIMIT)
        except Exception:
            return None
    elif codec!="raw":
        return None
    if len(data)==size and hashlib.sha256(data).hexdigest()==checksum:
        return data


class ReadCache:
    def __init__(self):
        self.lock = threading.RLock()
        self.memory = OrderedDict()
        self.size = 0
        self.metrics = Counter()
        self.policies = {}

    def _count(self,key,n=1):
        with self.lock:
            self.metrics[key]+=n

    def _policy(self,scope):
        # The settings generation is an inter-process fence. Unreadable state is never a hit.
        try:
            epoch = (root()/"policy.epoch").read_bytes()
        except FileNotFoundError:
            return dict(DEFAULT),None
        if len(epoch)!=32:
            return dict(DEFAULT),None
        with self.lock:
            if self.policies.get(scope,(None,))[0]==epoch:
                return self.policies[scope][1:]
        with _db() as db:
            rows = list(db.execute("SELECT scope,policy,generation FROM settings WHERE scope IN (?,?) "
                                   "ORDER BY scope", (GLOBAL,scope)))
        result = dict(DEFAULT)
        for _,raw,_ in rows:
            result.update(json.loads(raw))
        fence = tuple(row[2] for row in rows)
        with self.lock:
            if len(self.policies)>256:
                self.policies.clear()
            self.policies[scope] = epoch,result,fence
        return result,fence

    def control(self, registry, args):
        action = args["action"]
        kind = args.get("scope","database" if args.get("instance_id") else "global")
        if kind not in ("global","database"):
            raise ValueError("Invalid cache scope")
        scope = GLOBAL
        if kind=="database":
            info = registry.get_instance(args.get("instance_id"))
            if not info or not info.get("idb_path"):
                raise ValueError("Select an instance with an IDB path")
            scope = _scope(info)
        updates = {k:v for k,v in args.items() if k not in ("action","scope","instance_id")}
        limits = dict(memory_mb=(0,4096),disk_mb=(0,65536),ttl_sec=(1,86400))
        for key,v in updates.items():
            if key not in DEFAULT or type(v)!=type(DEFAULT[key]):
                raise ValueError(f"Bad cache option {key}")
            if key in limits and not limits[key][0]<=v<=limits[key][1]:
                raise ValueError(f"Invalid {key} range {limits[key]}")
        if action in ("configure","verify","clear","invalidate","inherit","stop"):
            with _changing_policy() as db:
                row = db.execute("SELECT policy FROM settings WHERE scope=?", (scope,)).fetchone()
                policy = json.loads(row[0]) if row else {}
                if action=="stop":
                    scope,kind,policy = GLOBAL,"global",dict(enabled=False)
                    db.execute("DELETE FROM settings")
                elif action=="inherit":
                    policy = {}
                elif action=="verify":
                    policy.update(enabled=True,verify=updates.get("verify",True))
                elif action=="configure":
                    policy.update(updates)
                db.execute("INSERT OR REPLACE INTO settings VALUES(?,?,?)",(scope,encode(policy),uuid.uuid4().hex))
                if scope==GLOBAL:
                    db.execute("DELETE FROM entries")
                    db.execute("DELETE FROM leases")
                else:
                    db.execute("DELETE FROM entries WHERE scope=?",(scope,))
            with self.lock:
                self.memory.clear()
                self.size = 0
        elif action not in ("stats","status"):
            raise ValueError("Unknown cache control action")
        settings,_ = self._policy(scope)
        with _db() as db:
            num,total = db.execute("SELECT COUNT(*),coalesce(sum(length(payload)),0) FROM entries "
                                   "WHERE scope=? OR ?='*'",(scope,scope)).fetchone()
        with self.lock:
            return dict(scope=kind,settings=dict(settings),tools=sorted(read_generation.READS),memory_bytes=self.size,
                        disk_entries=num,payload_bytes=total,process_counts=dict(self.metrics))

    def _remember(self,key,raw,created,expires,cap):
        with self.lock:
            old = self.memory.pop(key,None)
            if old:
                self.size-=len(old[0])
            if len(raw)<=cap:
                self.memory[key] = raw,created,expires
                self.size+=len(raw)
            while self.size>cap:
                self.size-=len(self.memory.popitem(last=False)[1][0])

    def _get(self,key,cfg):
        now = time.time()
        cap = cfg["memory_mb"]<<20
        with self.lock:
            hit = self.memory.get(key)
            if cap and hit and hit[1]<=now<hit[2]:
                self.memory.move_to_end(key)
                return "ram",json.loads(hit[0])
        if not cfg["disk_mb"]:
            return None,None
        with _db() as db:
            row = db.execute("SELECT created,expires,codec,payload,size,checksum FROM entries "
                             "WHERE key=? AND created<=? AND expires>? AND length(payload)<=?",
                             (key,now,now,LIMIT)).fetchone()
        if row:
            raw = _decode(*row[2:])
            if raw:
                self._remember(key,raw,row[0],row[1],cap)
                if now-row[0]>30:
                    with _db(True) as db:
                        db.execute("UPDATE entries SET touched=? WHERE key=? AND touched<?",(now,key,now-30))
                return "disk",json.loads(raw)
            self._count("corrupt")
        return None,None

    def _put(self,key,scope,value,cfg,fence,owner=None):
        raw = encode(value)
        if len(raw)>LIMIT:
            self._count("oversized")
            return
        now = time.time()
        expires = now+cfg["ttl_sec"]
        cap = cfg["disk_mb"]<<20
        if cap:
            codec,packed = _codec(raw,cfg["compress"])
            if len(packed)>cap or shutil.disk_usage(root()).free < len(packed)+(64<<20):
                return
            with _db(True) as db:
                current = tuple(r[0] for r in db.execute(
                    "SELECT generation FROM settings WHERE scope IN (?,?) ORDER BY scope",(GLOBAL,scope)))
                if current!=fence:
                    return
                if owner and not db.execute("SELECT 1 FROM leases WHERE key=? AND owner=? AND deadline>?",
                                            (key,owner,time.time())).fetchone():
                    return
                db.execute("DELETE FROM entries WHERE expires<=? OR created>?",(now,now))
                db.execute("INSERT OR REPLACE INTO entries VALUES(?,?,?,?,?,?,?,?,?)",
                           (key,scope,now,expires,now,codec,hashlib.sha256(raw).hexdigest(),len(raw),packed))
                total = db.execute("SELECT sum(length(payload)) FROM entries").fetchone()[0]
                while total>cap:
                    oldest,n = db.execute("SELECT key,length(payload) FROM entries ORDER BY touched LIMIT 1").fetchone()
                    db.execute("DELETE FROM entries WHERE key=?",(oldest,))
                    total-=n
                    self._count("evictions")
        self._remember(key,raw,now,expires,cfg["memory_mb"]<<20)

    def read(self,info,params,event,send):
        name = params["name"]
        generation = read_generation.current(info,name)
        if not generation:
            self._count("unavailable")
            return send()
        scope = _scope(info)
        try:
            cfg,fence = self._policy(scope)
            if cfg["enabled"]:
                key = digest([scope,generation,info["pid"],info["port"],params,fence])
                tier,cached = self._get(key,cfg)
        except (OSError,ValueError,TypeError,sqlite3.Error):
            self._count("storage_error")
            return send()
        if not cfg["enabled"]:
            return send()
        _cancel(event)
        if cached is not None and not cfg["verify"]:
            if self._same(info,name,generation,scope,fence):
                _cancel(event)
                self._count(tier+"_hits")
                return cached
            self._count("invalidated")
            return send()
        self._count("live")
        value = send()
        _cancel(event)
        if not self._same(info,name,generation,scope,fence):
            self._count("discarded")
            return value
        if cached is not None:
            self._count("verified")
            if cached!=value:
                self._count("mismatch")
                self.control(None,dict(action="stop"))
                return value
        if (isinstance(value,dict) and not value.get("isError") and "structuredContent" in value and _valid(value)):
            try:
                self._put(key,scope,value,cfg,fence)
            except (OSError,ValueError,TypeError,sqlite3.Error):
                self._count("storage_error")
        return value

    def _same(self,info,name,generation,scope,fence):
        try:
            return self._policy(scope)[1]==fence and read_generation.current(info,name)==generation
        except (OSError,ValueError,TypeError,sqlite3.Error):
            return False
