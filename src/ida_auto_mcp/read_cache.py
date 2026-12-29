"""Shared caching for complete, detached, generation-checked MCP read responses."""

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
from .filelock import FileLock, FileLockTimeout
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
DEFAULT = dict(
    enabled=True, verify=False, measure_tokens=False, memory_mb=256, disk_mb=2048, ttl_sec=86400, compress=True
)
LIMIT = 8 << 20
GLOBAL = "*"
CONTROL = dict(
    name="cache_control",
    description="Local result cache. Enabled by default for eligible Windows GUI and IDALib reads. Per-IDB settings inherit global defaults. "
    "Use status with instance_id for current eligibility and bypass reason. TTL defaults to 24 hours. Identical disk payloads are shared across independently verified instances. Set disk_mb=0 for memory only. verify compares hits with live reads. Emergency stop clears all scopes.",
    inputSchema=dict(
        type="object",
        required=["action"],
        additionalProperties=False,
        properties={
            "action": dict(
                type="string",
                enum=["status", "configure", "inherit", "clear", "invalidate", "stats", "verify", "stop"],
            ),
            "scope": dict(type="string", enum=["global", "database"]),
            "instance_id": dict(type="string"),
            **{k: dict(type="boolean" if isinstance(v, bool) else "integer") for k, v in DEFAULT.items()},
        },
    ),
)


# A zero-length payload references an identical nonempty entry. Keep each
# worker's own generation, policy and expiration. Older readers safely miss
# on an empty payload. Install lazily for stores created by previous releases.
def _share_schema(db):
    db.execute("CREATE INDEX IF NOT EXISTS content_key ON entries(checksum,codec,size)")
    db.execute("""
        CREATE TRIGGER IF NOT EXISTS transfer_content BEFORE DELETE ON entries
        WHEN length(OLD.payload)>0
        BEGIN
          UPDATE entries SET payload=OLD.payload WHERE key=(
            SELECT key FROM entries WHERE checksum=OLD.checksum AND codec=OLD.codec
            AND size=OLD.size AND length(payload)=0 ORDER BY expires DESC LIMIT 1
          );
        END
    """)


def _db(write=False):
    return transaction("reads", SCHEMA, write=write, timeout=0.06)


@contextmanager
def _changing_policy():
    # Fence readers before changing SQLite, including on abrupt process death.
    marker = root() / "policy.epoch"
    with FileLock(str(marker) + ".lock", timeout=1):
        marker.write_bytes(b"")
        with _db(True) as db:
            yield db
        marker.write_bytes(uuid.uuid4().hex.encode())


def _scope(info):
    return digest([os.path.normcase(os.path.abspath(info["idb_path"])), info.get("input_fingerprint")])


def _valid(data):
    if isinstance(data, list):
        return all(_valid(v) for v in data)
    if isinstance(data, dict):
        return not any(
            data.get(k)
            for k in (
                "error",
                "errors",
                "truncated",
                "partial",
                "timed_out",
                "cancelled",
                "unstable_functions",
                "cache_id",
                "_output_truncated",
                "download_url",
            )
        ) and all(_valid(v) for v in data.values())
    return True


def _cancel(event):
    if event is not None and event.is_set():
        raise RequestCancelledError("Request cancelled while reading cache")


def _codec(data, compress):
    if compress and len(data) > 4096:
        try:
            import zstandard

            compressed = zstandard.ZstdCompressor(level=1).compress(data)
            if len(compressed) < len(data):
                return "zstd", compressed
        except ImportError:
            pass
    return "raw", data


def _decode(codec, data, size, checksum):
    if not 0 < size <= LIMIT or len(data) > LIMIT:
        return None
    if codec == "zstd":
        try:
            import zstandard

            if zstandard.frame_content_size(data) != size:
                return None
            data = zstandard.ZstdDecompressor().decompress(data, max_output_size=LIMIT)
        except Exception:
            return None
    elif codec != "raw":
        return None
    if len(data) == size and hashlib.sha256(data).hexdigest() == checksum:
        return data


class ReadCache:
    def __init__(self):
        self.lock = threading.RLock()
        self.memory = OrderedDict()
        self.size = 0
        self.metrics = Counter()
        self.policies = {}
        self.pending = {}

    def _count(self, key, n=1):
        with self.lock:
            self.metrics[key] += n

    def _policy(self, scope):
        # The settings generation is an inter-process fence. Unreadable state is never a hit.
        marker = root(create=False) / "policy.epoch"
        try:
            epoch = marker.read_bytes()
        except FileNotFoundError:
            # Bootstrap without resetting stored overrides. A concurrent stop
            # must win even if it runs between the first read and the lock.
            root()
            try:
                with FileLock(str(marker) + ".lock", timeout=1):
                    if not marker.exists():
                        marker.write_bytes(uuid.uuid4().hex.encode())
                    epoch = marker.read_bytes()
            except FileLockTimeout:
                return dict(DEFAULT, enabled=False), None
        if len(epoch) != 32:
            return dict(DEFAULT, enabled=False), None
        with self.lock:
            if self.policies.get(scope, (None,))[0] == epoch:
                return self.policies[scope][1:]
        with _db() as db:
            rows = list(
                db.execute(
                    "SELECT scope,policy,generation FROM settings WHERE scope IN (?,?) ORDER BY scope",
                    (GLOBAL, scope),
                )
            )
        result = dict(DEFAULT)
        for _, raw, _ in rows:
            result.update(json.loads(raw))
        fence = tuple(row[2] for row in rows)
        with self.lock:
            if len(self.policies) > 256:
                self.policies.clear()
            self.policies[scope] = epoch, result, fence
        return result, fence

    def control(self, registry, args):
        action = args["action"]
        kind = args.get("scope", "database" if args.get("instance_id") else "global")
        if kind not in ("global", "database"):
            raise ValueError("Invalid cache scope")
        scope = GLOBAL
        if kind == "database":
            info = registry.get_instance(args.get("instance_id"))
            if not info or not info.get("idb_path"):
                raise ValueError("Select an instance with an IDB path")
            scope = _scope(info)
        updates = {k: v for k, v in args.items() if k not in ("action", "scope", "instance_id")}
        limits = dict(memory_mb=(0, 4096), disk_mb=(0, 65536), ttl_sec=(1, 86400))
        for key, v in updates.items():
            if key not in DEFAULT or type(v) != type(DEFAULT[key]):
                raise ValueError(f"Bad cache option {key}")
            if key in limits and not limits[key][0] <= v <= limits[key][1]:
                raise ValueError(f"Invalid {key} range {limits[key]}")
        if action == "configure" and updates.get("measure_tokens"):
            import tiktoken

            self.tokenizer = tiktoken.get_encoding("o200k_base")
        if action in ("configure", "verify", "clear", "invalidate", "inherit", "stop"):
            with _changing_policy() as db:
                row = db.execute("SELECT policy FROM settings WHERE scope=?", (scope,)).fetchone()
                policy = json.loads(row[0]) if row else {}
                if action == "stop":
                    scope, kind, policy = GLOBAL, "global", dict(enabled=False)
                    db.execute("DELETE FROM settings")
                elif action == "inherit":
                    policy = {}
                elif action == "verify":
                    policy.update(enabled=True, verify=updates.get("verify", True))
                elif action == "configure":
                    policy.update(updates)
                db.execute(
                    "INSERT OR REPLACE INTO settings VALUES(?,?,?)", (scope, encode(policy), uuid.uuid4().hex)
                )
                if scope == GLOBAL:
                    db.execute("DELETE FROM entries")
                    db.execute("DELETE FROM leases")
                else:
                    db.execute("DELETE FROM entries WHERE scope=?", (scope,))
            with self.lock:
                self.memory.clear()
                self.size = 0
        elif action not in ("stats", "status"):
            raise ValueError("Unknown cache control action")
        settings, _ = self._policy(scope)
        with _db() as db:
            num, total = db.execute(
                "SELECT COUNT(*),coalesce(sum(length(payload)),0) FROM entries WHERE scope=? OR ?='*'",
                (scope, scope),
            ).fetchone()
        availability = read_generation.availability(info, settings) if kind == "database" else None
        with self.lock:
            return dict(
                **({"availability": availability} if availability else {}),
                scope=kind,
                settings=dict(settings),
                tools=sorted(read_generation.READS),
                memory_bytes=self.size,
                disk_entries=num,
                payload_bytes=total,
                process_counts=dict(self.metrics),
            )

    def _remember(self, key, raw, created, expires, cap):
        with self.lock:
            old = self.memory.pop(key, None)
            if old:
                self.size -= len(old[0])
            if len(raw) <= cap:
                self.memory[key] = raw, created, expires
                self.size += len(raw)
            while self.size > cap:
                self.size -= len(self.memory.popitem(last=False)[1][0])

    def _get(self, key, cfg):
        now = time.time()
        cap = cfg["memory_mb"] << 20
        with self.lock:
            hit = self.memory.get(key)
            if cap and hit and hit[1] <= now < hit[2]:
                self.memory.move_to_end(key)
                return "ram", json.loads(hit[0])
        if not cfg["disk_mb"]:
            return None, None
        with _db() as db:
            row = db.execute(
                "SELECT created,expires,codec,payload,size,checksum FROM entries "
                "WHERE key=? AND created<=? AND expires>? AND length(payload)<=?",
                (key, now, now, LIMIT),
            ).fetchone()
            if row and row[3] == b"":
                # The alias itself passed the worker-specific key and TTL checks.
                # A donor is only a byte store. Verify against the alias digest.
                donor = db.execute(
                    "SELECT payload FROM entries WHERE checksum=? AND codec=? AND size=? "
                    "AND length(payload) BETWEEN 1 AND ? LIMIT 1",
                    (row[5], row[2], row[4], LIMIT),
                ).fetchone()
                if not donor:
                    return None, None
                row = (*row[:3], donor[0], *row[4:])
                self._count("shared_payload_reads")
        if row:
            raw = _decode(*row[2:])
            if raw:
                self._remember(key, raw, row[0], row[1], cap)
                if now - row[0] > 30:
                    with _db(True) as db:
                        db.execute(
                            "UPDATE entries SET touched=? WHERE key=? AND touched<?", (now, key, now - 30)
                        )
                return "disk", json.loads(raw)
            self._count("corrupt")
        return None, None

    def _put(self, key, scope, value, cfg, fence, owner=None):
        raw = encode(value)
        if len(raw) > LIMIT:
            self._count("oversized")
            return
        now = time.time()
        expires = now + cfg["ttl_sec"]
        cap = cfg["disk_mb"] << 20
        if cap:
            codec, packed = _codec(raw, cfg["compress"])
            if len(packed) > cap or shutil.disk_usage(root()).free < len(packed) + (64 << 20):
                return
            with _db(True) as db:
                current = tuple(
                    r[0]
                    for r in db.execute(
                        "SELECT generation FROM settings WHERE scope IN (?,?) ORDER BY scope", (GLOBAL, scope)
                    )
                )
                if current != fence:
                    return
                if (
                    owner
                    and not db.execute(
                        "SELECT 1 FROM leases WHERE key=? AND owner=? AND deadline>?",
                        (key, owner, time.time()),
                    ).fetchone()
                ):
                    return
                _share_schema(db)
                # DELETE explicitly so that the transfer trigger also runs on refresh.
                # Compression and lock contention can let another writer commit
                # after our capture time. Only detect clock rollback under the lock.
                cutoff = time.time()
                if not now <= cutoff < expires:
                    return
                db.execute("DELETE FROM entries WHERE expires<=? OR created>?", (cutoff, cutoff))
                db.execute("DELETE FROM entries WHERE key=?", (key,))
                checksum = hashlib.sha256(raw).hexdigest()
                if len(packed) >= 512 and db.execute(
                    "SELECT 1 FROM entries WHERE checksum=? AND codec=? AND size=? AND payload=? LIMIT 1",
                    (checksum, codec, len(raw), packed),
                ).fetchone():
                    self._count("shared_payload_writes")
                    self._count("disk_bytes_saved", len(packed))
                    packed = b""
                db.execute(
                    "INSERT INTO entries VALUES(?,?,?,?,?,?,?,?,?)",
                    (key, scope, now, expires, now, codec, checksum, len(raw), packed),
                )
                # Account for alias metadata too. Evicting a donor can move its
                # bytes to another live entry without reducing payload size.
                total = db.execute("SELECT sum(256+length(payload)) FROM entries").fetchone()[0]
                while total > cap:
                    oldest, n = db.execute(
                        "SELECT key,length(payload) FROM entries ORDER BY touched LIMIT 1"
                    ).fetchone()
                    changed = db.total_changes
                    db.execute("DELETE FROM entries WHERE key=?", (oldest,))
                    total -= 256 + (n if db.total_changes == changed + 1 else 0)
                    self._count("evictions")
        self._remember(key, raw, now, expires, cfg["memory_mb"] << 20)

    def _wait(self, flight, event, deadline):
        while not flight.done.wait(0.01):
            _cancel(event)
            if time.monotonic() >= deadline:
                raise RequestCancelledError("Shared read deadline reached")

    def wait_pending(self, info, params, event):
        """Join only an identical pending local read before retrying ordinary routing guards."""
        with self.lock:
            flight = self.pending.get(digest([_scope(info), info["pid"], info["port"], params]))
            if not flight:
                return False
            flight.attach(event)
        try:
            self._wait(flight, event, time.monotonic() + 120)
        finally:
            flight.detach(event)
        return True

    @contextmanager
    def _lease(self, key, event, deadline, enabled):
        owner = uuid.uuid4().hex
        if not enabled:
            yield None
            return
        try:
            while True:
                _cancel(event)
                with _db(True) as db:
                    db.execute("DELETE FROM leases WHERE deadline<=?", (time.time(),))
                    acquired = db.execute(
                        "INSERT OR IGNORE INTO leases VALUES(?,?,?)", (key, owner, time.time() + 120)
                    ).rowcount
                if acquired:
                    break
                self._count("lease_waits")
                if time.monotonic() >= deadline:
                    raise RequestCancelledError("Cache lease deadline reached")
                time.sleep(0.015)
        except (OSError, sqlite3.Error):
            yield None
            return
        try:
            yield owner
        finally:
            try:
                with _db(True) as db:
                    db.execute("DELETE FROM leases WHERE key=? AND owner=?", (key, owner))
            except (OSError, sqlite3.Error):
                pass

    def read(self, info, params, event, send, shared_send=None):
        name = params["name"]
        scope = _scope(info)
        try:
            cfg, fence = self._policy(scope)
            generation = read_generation.current(info, name) if cfg["enabled"] else None
            if generation:
                key = digest([scope, generation, info["pid"], info["port"], params, fence])
                tier, cached = self._get(key, cfg)
        except (OSError, ValueError, TypeError, sqlite3.Error):
            self._count("storage_error")
            return send()
        if not generation:
            if cfg["enabled"]:
                self._count("unavailable")
            return send()
        _cancel(event)
        if cached is not None and not cfg["verify"]:
            if self._same(info, name, generation, scope, fence):
                _cancel(event)
                self._count(tier + "_hits")
                return cached
            self._count("invalidated")
            return send()
        if cfg["verify"]:
            return self._fill(info, name, generation, scope, fence, key, cfg, cached, send, event, None)
        ticket = digest([scope, info["pid"], info["port"], params])
        with self.lock:
            leader = ticket not in self.pending
            flight = self.pending.setdefault(ticket, _Flight())
            flight.attach(event)
        budget = params.get("arguments", {}).get("timeout_sec", 120)
        deadline = time.monotonic() + (budget if type(budget) == int and 0 < budget <= 900 else 120)
        try:
            if not leader:
                self._count("shared")
                self._wait(flight, event, deadline)
                return self._after_wait(info, name, generation, scope, fence, key, cfg, send, event)
            with self._lease(key, flight, deadline, cfg["disk_mb"]) as owner:
                if owner:
                    try:
                        _, result = self._get(key, cfg)
                    except (OSError, ValueError, TypeError, sqlite3.Error):
                        result = None
                    if result is not None and self._same(info, name, generation, scope, fence):
                        self._count("shared")
                        _cancel(event)
                        return result
                result = self._fill(
                    info,
                    name,
                    generation,
                    scope,
                    fence,
                    key,
                    cfg,
                    None,
                    (lambda: shared_send(flight)) if shared_send else send,
                    flight,
                    owner,
                )
                _cancel(event)
                return result
        finally:
            flight.detach(event)
            if leader:
                with self.lock:
                    self.pending.pop(ticket, None)
                    flight.done.set()

    def _after_wait(self, info, name, generation, scope, fence, key, cfg, send, event):
        _cancel(event)
        try:
            _, result = self._get(key, cfg)
            if result is not None and self._same(info, name, generation, scope, fence):
                return result
        except (OSError, ValueError, TypeError, sqlite3.Error):
            pass
        return send()

    def _fill(self, info, name, generation, scope, fence, key, cfg, cached, send, event, owner):
        self._count("live")
        started = time.monotonic_ns()
        value = send()
        self._count("live_us", (time.monotonic_ns() - started) // 1000)
        _cancel(event)
        if not self._same(info, name, generation, scope, fence):
            self._count("discarded")
            return value
        if cached is not None:
            self._count("verified")
            if cached != value:
                self._count("mismatch")
                self.control(None, dict(action="stop"))
                return value
        if (
            isinstance(value, dict)
            and not value.get("isError")
            and "structuredContent" in value
            and _valid(value)
        ):
            try:
                self._put(key, scope, value, cfg, fence, owner)
            except (OSError, ValueError, TypeError, sqlite3.Error):
                self._count("storage_error")
        return value

    def _same(self, info, name, generation, scope, fence):
        try:
            return self._policy(scope)[1] == fence and read_generation.current(info, name) == generation
        except (OSError, ValueError, TypeError, sqlite3.Error):
            return False


class _Flight:
    def __init__(self):
        self.done = threading.Event()
        self.lock = threading.Lock()
        self.events = []

    def attach(self, event):
        with self.lock:
            self.events.append(event)

    def detach(self, event):
        with self.lock:
            self.events.remove(event)

    def is_set(self):
        with self.lock:
            return all(event is not None and event.is_set() for event in self.events)


READ = dict(
    name="cache_read",
    description="Read an eligible tool with optional digest suppression or changes since a private result_id. "
    "Select a field or array item using path, e.g. ['lines','0']. For historical reads set result_id. "
    "Use fresh to bypass both tiers. Deltas contain replacement [path,value] pairs and removed paths.",
    inputSchema=dict(
        type="object",
        required=["instance_id", "tool", "params"],
        additionalProperties=False,
        properties=dict(
            instance_id=dict(type="string"),
            tool=dict(type="string", enum=sorted(read_generation.READS)),
            params=dict(type="object"),
            path=dict(type="array", items=dict(type="string")),
            if_digest=dict(type="string"),
            since_revision=dict(type="string"),
            result_id=dict(type="string"),
            changes_only=dict(type="boolean"),
            fresh=dict(type="boolean"),
            max_output_chars=dict(type="integer", minimum=0),
        ),
    ),
)


def difference(old, new):
    replacements, removed = [], []

    def compare(a, b, path):
        if type(a) != type(b):
            replacements.append([path, b])
        elif isinstance(a, dict):
            removed.extend(path + [k] for k in sorted(a.keys() - b.keys()))
            for k, v in b.items():
                if k not in a:
                    replacements.append([path + [k], v])
                else:
                    compare(a[k], v, path + [k])
        elif isinstance(a, list) and len(a) == len(b):
            for i, (l, r) in enumerate(zip(a, b)):
                compare(l, r, path + [i])
        elif a != b:
            replacements.append([path, b])

    compare(old, new, [])
    return dict(replace=replacements, removed=removed)


class Views:
    """Bounded per-server historical results. Never shared via SQLite."""

    def __init__(self):
        self.items = OrderedDict()
        self.lock = threading.Lock()
        self.size = 0

    def clear(self):
        with self.lock:
            self.items.clear()
            self.size = 0

    def query(self, router, args):
        ident, tool, params = args["instance_id"], args["tool"], args["params"]
        if (
            not ident
            or tool not in read_generation.READS
            or not isinstance(params, dict)
            or set(params) & {"instance_id", "max_output_chars"}
        ):
            raise ValueError("Select an ordinary read and its worker parameters")
        info = router.registry.get_instance(ident)
        if not info or not info.get("idb_path"):
            raise ValueError("Select a registered instance")
        scope = _scope(info)
        cache = router.read_cache
        cfg, fence = cache._policy(scope)
        path = args.get("path", [])
        if not isinstance(path, list) or not all(isinstance(k, str) for k in path):
            raise ValueError("Expected a list of path components")
        identity = digest([scope, ident, info["pid"], info["port"], tool, params, path, fence])
        previous = args.get("since_revision")
        historical = args.get("result_id")
        if args.get("changes_only") and not previous:
            raise ValueError("Pass the previous result_id as since_revision")
        if sum(bool(args.get(k)) for k in ("since_revision", "if_digest", "result_id")) > 1:
            raise ValueError("Choose one baseline or historical view")
        if previous or historical:
            with self.lock:
                row = self.items.get(previous or historical)
            if not row or row[0] != identity or time.monotonic() >= row[1]:
                raise ValueError("Missing or expired result. Restart with the full query.")
            old = json.loads(row[2])
            if historical:
                if args.get("fresh"):
                    raise ValueError("Cannot refresh a historical result")
                return dict(historical=True, result=old, digest=digest(old))
        request = dict(name=tool, arguments=dict(params, instance_id=ident))
        response = (
            router._route("tools/call", request, fresh=True)
            if args.get("fresh")
            else router.route_request("tools/call", request)
        )
        if (
            response.get("error")
            or response.get("isError")
            or "structuredContent" not in response
            or not _valid(response)
        ):
            return dict(error="Read incomplete. Inspect the live tool.", response=response)
        value = response["structuredContent"]
        if isinstance(value, dict) and set(value) == {"result"}:
            value = value["result"]
        for component in path:
            if isinstance(value, list) and component.isdecimal():
                value = value[int(component)]
            elif isinstance(value, dict):
                value = value[component]
            else:
                raise ValueError("Invalid path")
        raw = encode(value)
        checksum = hashlib.sha256(raw).hexdigest()
        if args.get("if_digest") == checksum:
            cache._count("suppressed_bytes", len(raw))
            result = dict(unchanged=True, digest=checksum)
            if cfg["measure_tokens"]:
                # Compare response bodies only. Never fetch a tokenizer on the request path.
                try:
                    tokenizer = cache.tokenizer
                    cache._count("full_output_tokens", len(tokenizer.encode_ordinary(raw.decode())))
                    cache._count(
                        "delta_output_tokens", len(tokenizer.encode_ordinary(encode(result).decode()))
                    )
                except (ImportError, AttributeError, ValueError):
                    cache._count("tokenizer_unavailable")
            return result
        out = dict(digest=checksum)
        if previous:
            out.update(difference(old, value), unchanged=old == value)
        else:
            out["result"] = value
        cap = min(32, cfg["memory_mb"]) << 20
        if cfg["enabled"] and len(raw) <= min(cap, LIMIT) and cache._policy(scope)[1] == fence:
            with self.lock:
                while self.items and (self.size + len(raw) > cap or len(self.items) >= 128):
                    self.size -= len(self.items.popitem(last=False)[1][2])
                key = uuid.uuid4().hex
                self.size += len(raw)
                self.items[key] = (identity, time.monotonic() + cfg["ttl_sec"], raw)
                out["result_id"] = key
        return out
