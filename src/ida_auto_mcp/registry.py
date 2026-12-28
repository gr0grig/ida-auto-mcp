"""Instance registry for ida-auto-mcp.

Manages the global registry of IDA Pro instances with atomic file operations.
"""

import copy
import ipaddress
import json
import os
import stat
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .filelock import FileLock
from .instance_id import generate_instance_id, resolve_collision

# Allowed hosts for instance registration (loopback only to prevent SSRF)
_ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _is_loopback_host(host: str) -> bool:
    """Check if a host string resolves to a loopback address.

    Only allows 127.0.0.1, localhost, and ::1 to prevent SSRF attacks
    via registry file manipulation.
    """
    if not host or not isinstance(host, str):
        return False
    host = host.strip().lower()
    if host in _ALLOWED_HOSTS:
        return True
    try:
        addr = ipaddress.ip_address(host)
        return addr.is_loopback
    except ValueError:
        return False


def _valid_port(port: Any) -> bool:
    return type(port) is int and 1 <= port <= 65535


def _valid_pid(pid: Any) -> bool:
    return type(pid) is int and pid >= 0


def _validate_instance_entry(instance_id: str, entry: Any) -> bool:
    """Validate the schema of an instance registry entry.

    Returns True if the entry passes validation, False otherwise.
    Invalid entries are logged to stderr and skipped.
    """
    if not isinstance(entry, dict):
        print(f"[ida-auto-mcp] Warning: invalid registry entry '{instance_id}': not a dict",
              file=sys.stderr)
        return False

    # Validate port: must be an integer in valid range
    port = entry.get("port")
    if not _valid_port(port):
        print(f"[ida-auto-mcp] Warning: invalid port in registry entry '{instance_id}': {port!r}",
              file=sys.stderr)
        return False

    # Validate host: must be a loopback address
    host = entry.get("host", "127.0.0.1")
    if not _is_loopback_host(host):
        print(f"[ida-auto-mcp] Warning: non-loopback host in registry entry '{instance_id}': {host!r}",
              file=sys.stderr)
        return False

    # Validate pid: must be a non-negative integer if present
    pid = entry.get("pid")
    if pid is not None and not _valid_pid(pid):
        print(f"[ida-auto-mcp] Warning: invalid pid in registry entry '{instance_id}': {pid!r}",
              file=sys.stderr)
        return False

    return True

REGISTRY_PATH_ENV = "IDA_AUTO_MCP_REGISTRY_PATH"
MAX_INSTANCES = 100  # Prevent unbounded registry growth
MAX_EXPIRED = 200    # Prevent unbounded expired list growth
ALLOWED_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def get_default_registry_path() -> str:
    """Resolve default registry path.

    Resolution order:
    1. IDA_AUTO_MCP_REGISTRY_PATH environment variable
    2. ~/.ida-mcp/instances.json
    """
    override = os.environ.get(REGISTRY_PATH_ENV, "").strip()
    if override:
        return override
    return str(Path.home() / ".ida-mcp" / "instances.json")


class InstanceRegistry:
    """Thread-safe registry of IDA Pro instances.

    Stores instance metadata in ~/.ida-mcp/instances.json with file locking.
    Tracks active instances, expired instances, and the currently active instance.
    """

    def __init__(self, registry_path: str | None = None):
        """Initialize the registry.

        Args:
            registry_path: Path to registry JSON file (default: ~/.ida-mcp/instances.json)
        """
        if registry_path is None:
            registry_path = get_default_registry_path()

        self.registry_path = registry_path
        self.lock_path = registry_path + ".lock"

        # In-process read cache: avoids re-acquiring the file lock and
        # re-parsing instances.json on every read. Writes go through
        # _save (atomic os.replace), so a (mtime_ns, size, ino) signature
        # reliably detects changes made by other processes.
        self._cache_lock = threading.Lock()
        self._cached_data: dict[str, Any] | None = None
        self._cached_sig: tuple | None = None

        # Ensure parent directory exists with restrictive permissions
        registry_dir = os.path.dirname(self.registry_path)
        if registry_dir and not os.path.exists(registry_dir):
            os.makedirs(registry_dir, exist_ok=True)
            # Set directory permissions to owner-only (0o700) on Unix
            if sys.platform != "win32":
                os.chmod(registry_dir, stat.S_IRWXU)

    def _iso_timestamp(self) -> str:
        """Generate ISO 8601 timestamp string."""
        return datetime.now(timezone.utc).isoformat()

    def _parse_timestamp(self, timestamp_str: str) -> float:
        """Parse ISO 8601 timestamp to Unix epoch time.

        Args:
            timestamp_str: ISO 8601 formatted timestamp

        Returns:
            Unix timestamp (seconds since epoch)
        """
        try:
            # Try parsing ISO format with timezone
            dt = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
            return dt.timestamp()
        except (ValueError, AttributeError):
            # Fallback: treat as very old (epoch 0)
            return 0.0

    def _file_signature(self) -> tuple | None:
        """Stat-based change signature of the registry file (None if missing)."""
        try:
            st = os.stat(self.registry_path)
            return (st.st_mtime_ns, st.st_size, st.st_ino)
        except OSError:
            return None

    def _cache_get(self, sig: tuple | None) -> dict[str, Any] | None:
        """Return a copy of the cached data if *sig* matches, else None."""
        if sig is None:
            return None
        with self._cache_lock:
            if self._cached_data is not None and sig == self._cached_sig:
                return copy.deepcopy(self._cached_data)
        return None

    def _cache_put(self, data: dict[str, Any], sig: tuple | None) -> None:
        """Store *data* in the read cache under signature *sig*."""
        if sig is None:
            return
        with self._cache_lock:
            self._cached_data = copy.deepcopy(data)
            self._cached_sig = sig

    def _snapshot(self) -> dict[str, Any]:
        """Read-only registry snapshot, served from cache when unchanged.

        Lock-free on cache hit: _save uses atomic os.replace, so readers
        never observe a partial file and the signature check is sufficient.
        """
        cached = self._cache_get(self._file_signature())
        if cached is not None:
            return cached
        # Writers publish a whole file with os.replace. Never quarantine a
        # registry from an optimistic read, recheck under the writer lock.
        try:
            return self._load(read_only=True)
        except (OSError, ValueError):
            with FileLock(self.lock_path):
                return self._load()

    def _load(self, *, read_only=False) -> dict[str, Any]:
        """Load registry data from disk (assumes lock held)."""
        # Signature taken before reading: if the file changes mid-read we
        # cache under a stale signature and simply re-read next time.
        sig = self._file_signature()
        cached = self._cache_get(sig)
        if cached is not None:
            return cached
        try:
            with open(self.registry_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("Registry root must be an object")
        except FileNotFoundError:
            return {"instances": {}, "active_instance": None, "expired": {}}
        except ValueError:
            if read_only:
                raise
            # Quarantine corrupted file and recover with empty registry.
            try:
                # Use unpredictable suffix for quarantine name (prevents symlink attacks)
                import uuid
                corrupt_suffix = uuid.uuid4().hex[:8]
                corrupt_path = self.registry_path + f".corrupt-{corrupt_suffix}"
                os.replace(self.registry_path, corrupt_path)
            except Exception:
                pass
            return {"instances": {}, "active_instance": None, "expired": {}}

        # Normalize missing keys from older schema variants.
        data.setdefault("instances", {})
        data.setdefault("active_instance", None)
        data.setdefault("expired", {})

        # Validate instance entries and remove invalid ones (V-03, V-12)
        valid_instances = {}
        for iid, entry in data["instances"].items():
            if _validate_instance_entry(iid, entry):
                valid_instances[iid] = entry
        data["instances"] = valid_instances

        self._cache_put(data, sig)
        return data

    def _save(self, data: dict[str, Any]) -> None:
        """Save registry data to disk atomically (assumes lock held)."""
        temp_fd = None
        temp_path = None
        try:
            # Use unpredictable temp file with restrictive permissions
            temp_fd, temp_path = tempfile.mkstemp(
                prefix="instances.",
                suffix=".tmp",
                dir=os.path.dirname(self.registry_path),
            )
            with os.fdopen(temp_fd, 'w', encoding='utf-8') as f:
                temp_fd = None  # fdopen takes ownership of fd
                json.dump(data, f, indent=2)

            # Atomic rename
            # A Windows reader can briefly deny delete sharing during publication.
            for attempt in range(6):
                try:
                    os.replace(temp_path, self.registry_path)
                    break
                except PermissionError as exc:
                    if attempt == 5 or getattr(exc, "winerror", None) not in (5, 32):
                        raise
                    time.sleep(.005 * (2 ** attempt))
            temp_path = None  # Rename succeeded, don't clean up

            # Set restrictive file permissions on Unix
            if sys.platform != "win32":
                os.chmod(self.registry_path, stat.S_IRUSR | stat.S_IWUSR)

            self._cache_put(data, self._file_signature())
        finally:
            # Clean up temp file on failure
            if temp_fd is not None:
                os.close(temp_fd)
            if temp_path is not None:
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass

    def register(self, pid: int, port: int, idb_path: str, **metadata) -> str:
        """Register a new IDA instance.

        Args:
            pid: Process ID
            port: MCP server port
            idb_path: Path to the IDB file being analyzed
            **metadata: Additional metadata (binary_name, binary_path, arch, host, etc.)

        Returns:
            Generated instance ID
        """
        if not _valid_port(port):
            raise ValueError(f"Invalid port: {port!r}")
        if not _valid_pid(pid):
            raise ValueError(f"Invalid pid: {pid!r}")
        with FileLock(self.lock_path):
            data = self._load()
            existing_ids = set(data["instances"].keys())

            # Security: enforce max instance count to prevent resource exhaustion
            if len(data["instances"]) >= MAX_INSTANCES:
                raise ValueError(
                    f"Registry full: maximum {MAX_INSTANCES} instances allowed. "
                    "Remove stale instances first."
                )

            # Security: validate host is localhost only (prevent SSRF)
            host = metadata.get("host", "127.0.0.1")
            if host not in ALLOWED_HOSTS:
                raise ValueError(
                    f"Invalid host '{host}': only localhost connections allowed"
                )

            # Generate instance ID
            candidate_id = generate_instance_id(pid, port, idb_path)
            instance_id = resolve_collision(candidate_id, existing_ids, pid, port, idb_path)

            # Store instance info with required fields
            instance_info = {
                "pid": pid,
                "host": host,
                "port": port,
                "binary_name": metadata.get("binary_name", "unknown"),
                "binary_path": metadata.get("binary_path", ""),
                "idb_path": idb_path,
                "arch": metadata.get("arch", "unknown"),
                "registered_at": self._iso_timestamp(),
                "last_heartbeat": self._iso_timestamp(),
            }
            # Add any extra metadata
            for key, value in metadata.items():
                if key not in instance_info:
                    instance_info[key] = value

            data["instances"][instance_id] = instance_info

            # Set as active if no active instance
            if data["active_instance"] is None:
                data["active_instance"] = instance_id

            self._save(data)
            return instance_id

    def unregister(self, instance_id: str) -> bool:
        """Remove an instance from the registry.

        Args:
            instance_id: Instance ID to remove

        Returns:
            True if instance was found and removed
        """
        with FileLock(self.lock_path):
            data = self._load()

            if instance_id not in data["instances"]:
                return False

            del data["instances"][instance_id]

            # Clear active if this was the active instance
            if data["active_instance"] == instance_id:
                # Set first remaining instance as active, or None
                remaining = list(data["instances"].keys())
                data["active_instance"] = remaining[0] if remaining else None

            self._save(data)
            return True

    def get_instance(self, instance_id: str) -> dict[str, Any] | None:
        """Get metadata for a specific instance.

        Args:
            instance_id: Instance ID

        Returns:
            Instance metadata dict, or None if not found
        """
        return self._snapshot()["instances"].get(instance_id)

    def peek_instances(self) -> dict[str, dict[str, Any]] | None:
        """Best-effort metadata for diagnostics only. Never lock, repair or route from this view."""
        try:
            return self._load(read_only=True)["instances"]
        except (OSError, ValueError, TypeError, AttributeError, KeyError):
            return None

    def list_instances(self) -> dict[str, dict[str, Any]]:
        """List all registered instances.

        Returns:
            Dict mapping instance_id -> metadata
        """
        return self._snapshot()["instances"]

    def fill_missing_identity(self, instance_id, expected, module, fingerprint):
        """Compare and update an incomplete registration without replacing the listener."""
        from .identity import normalize_fingerprint

        value = normalize_fingerprint(fingerprint)
        if not value or not module or module == "unknown":
            return False
        with FileLock(self.lock_path):
            data = self._load()
            row = data["instances"].get(instance_id)
            keys = ("pid", "port", "registered_at", "host", "idb_path", "type")
            if not row or any(row.get(k) != expected.get(k) for k in keys):
                return False
            if row.get("input_fingerprint") is not None or row.get("binary_name") not in (None, "", "unknown", module):
                return False
            row.update(binary_name=module, input_fingerprint=value)
            self._save(data)
            return True

    def update_heartbeat(self, instance_id: str) -> bool:
        """Update the last heartbeat timestamp for an instance.

        Args:
            instance_id: Instance ID

        Returns:
            True if instance was found and updated
        """
        with FileLock(self.lock_path):
            data = self._load()

            if instance_id not in data["instances"]:
                return False

            data["instances"][instance_id]["last_heartbeat"] = self._iso_timestamp()
            self._save(data)
            return True

    def get_active(self) -> str | None:
        """Get the currently active instance ID.

        Returns:
            Active instance ID, or None if no active instance
        """
        return self._snapshot()["active_instance"]

    def set_active(self, instance_id: str) -> bool:
        """Set the active instance.

        Args:
            instance_id: Instance ID to make active

        Returns:
            True if instance exists and was set active
        """
        with FileLock(self.lock_path):
            data = self._load()

            if instance_id not in data["instances"]:
                return False

            data["active_instance"] = instance_id
            self._save(data)
            return True

    def expire_instance(self, instance_id: str, reason: str, replaced_by: str | None = None) -> bool:
        """Move an instance to the expired list.

        Args:
            instance_id: Instance ID to expire
            reason: Reason for expiration (e.g., "binary_changed", "ida_closed", "stale_heartbeat")
            replaced_by: ID of the instance that replaced this one (if any)

        Returns:
            True if instance was found and expired
        """
        with FileLock(self.lock_path):
            data = self._load()

            if instance_id not in data["instances"]:
                return False

            self._expire(data, instance_id, reason, replaced_by)
            self._save(data)
            return True

    def _expire(self, data, instance_id, reason, replaced_by=None):
        instance = data["instances"].pop(instance_id)
        expired_info = {
            "binary_name": instance.get("binary_name", "unknown"),
            "binary_path": instance.get("binary_path", ""),
            "expired_at": self._iso_timestamp(),
            "reason": reason,
        }
        if replaced_by is not None:
            expired_info["replaced_by"] = replaced_by
        data["expired"][instance_id] = expired_info
        if data["active_instance"] == instance_id:
            data["active_instance"] = next(iter(data["instances"]), None)

    def expire_dead(self, observed):
        """Apply one liveness snapshot without retiring replacement registrations."""
        if not observed:
            self.cleanup_expired()
            return []
        removed = []
        with FileLock(self.lock_path):
            data = self._load()
            for iid, info in observed.items():
                if data["instances"].get(iid) == info:
                    self._expire(data, iid, "process_dead")
                    removed.append(iid)
            if self._prune_expired(data, 3600) or removed:
                self._save(data)
        return removed

    def get_expired(self, instance_id: str) -> dict[str, Any] | None:
        """Get metadata for a specific expired instance.

        Args:
            instance_id: Expired instance ID to look up

        Returns:
            Expired instance metadata dict, or None if not found
        """
        return self._snapshot().get("expired", {}).get(instance_id)

    def cleanup_expired(self, max_age_seconds: int = 3600) -> int:
        """Remove expired instances older than max_age.

        Args:
            max_age_seconds: Maximum age in seconds (default: 3600 = 1 hour, per spec)

        Returns:
            Number of removed instances
        """
        # _snapshot returns a private copy. Avoid serializing every list_instances
        # request behind concurrent database starts and heartbeats.
        if not self._prune_expired(self._snapshot(), max_age_seconds):
            return 0
        with FileLock(self.lock_path):
            data = self._load()
            removed = self._prune_expired(data, max_age_seconds)
            if removed:
                self._save(data)
            return removed

    def _prune_expired(self, data, max_age_seconds):
        expired = data["expired"]
        count = len(expired)
        now = time.time()
        for iid, info in list(expired.items()):
            if now - self._parse_timestamp(info.get("expired_at", "")) > max_age_seconds:
                del expired[iid]
        while len(expired) > MAX_EXPIRED:
            del expired[next(iter(expired))]
        return count - len(expired)

    def cleanup_stale(self, timeout_seconds: int = 120) -> list[str]:
        """Mark instances with stale heartbeats as expired.

        Args:
            timeout_seconds: Heartbeat timeout threshold (default: 120 seconds)

        Returns:
            List of expired instance IDs
        """
        with FileLock(self.lock_path):
            data = self._load()
            now = time.time()
            stale = []

            for instance_id, info in list(data["instances"].items()):
                last_heartbeat_str = info.get("last_heartbeat", "")
                last_heartbeat = self._parse_timestamp(last_heartbeat_str)

                if now - last_heartbeat > timeout_seconds:
                    # Move to expired with proper schema
                    expired_info = {
                        "binary_name": info.get("binary_name", "unknown"),
                        "binary_path": info.get("binary_path", ""),
                        "expired_at": self._iso_timestamp(),
                        "reason": "stale_heartbeat",
                    }
                    data["expired"][instance_id] = expired_info
                    del data["instances"][instance_id]
                    stale.append(instance_id)

            # Clear active if it became stale
            if data["active_instance"] in stale:
                remaining = list(data["instances"].keys())
                data["active_instance"] = remaining[0] if remaining else None

            if stale:
                self._save(data)
            return stale
