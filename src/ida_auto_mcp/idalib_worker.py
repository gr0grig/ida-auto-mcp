"""Headless idalib worker subprocess.

This module is launched by :class:`IdalibManager` as a child process.
It opens one binary via ``idapro``, registers all MCP tools from
:mod:`ida_auto_mcp.ida_mcp`, then serves them over HTTP JSON-RPC on
the given port.

Usage::

    python -m ida_auto_mcp.idalib_worker --host 127.0.0.1 --port 12345 /path/to/binary

**This is the only module that requires the ``idapro`` package.**
"""

from __future__ import annotations

import argparse
import atexit
import logging
import signal
import sys
import time
from pathlib import Path

from .identity import EMPTY_SNAPSHOT_BACKOFF, EMPTY_SNAPSHOT_EXIT, PACKED_OPEN_EXIT, PACKED_CONFLICT_EXIT, snapshot_stamp as _snapshot_stamp

logger = logging.getLogger("idalib-worker")


class PackedConflict(RuntimeError):
    """Native status 4 with a known conflict or unsafe retry."""


class PackedOpenFailure(RuntimeError):
    """Native status 4 with an unchanged packed file and no visible conflict."""


class EmptySnapshot(RuntimeError):
    """Repeatedly empty root in an unchanged packed database."""


def _open_verified(idapro, path: Path) -> tuple[str, dict]:
    """Open on IDA's main thread before arming any save-on-exit handler."""
    import ida_auto
    import ida_segment
    import ida_nalt
    from .identity import read_input_fingerprint

    stamp = _snapshot_stamp(path) if path.suffix.lower() in {".i64", ".idb"} else None
    # 9.5 can report success twice in a row with an empty root node.
    # Cap attempts and never persist or serve such a view.
    attempts = 4 if stamp is not None else 1
    for attempt in range(1, attempts + 1):
        status = idapro.open_database(str(path), run_auto_analysis=True)
        if status:
            from .identity import database_open_diagnostic
            hint = ". Database initialization failed. " + database_open_diagnostic(path) if status == 4 else ""
            error = f"idapro.open_database returned {status} for {path}{hint}"
            if stamp and status == 4 and "undetermined:" in hint and _snapshot_stamp(path) == stamp:
                raise PackedOpenFailure(error)
            if stamp and status == 4:
                raise PackedConflict(error)
            raise RuntimeError(error)
        try:
            if not ida_auto.auto_wait():
                raise RuntimeError("Initial autoanalysis interrupted")
            module = ida_nalt.get_root_filename()
            fingerprint = read_input_fingerprint()
            if isinstance(module, str) and module.strip() and fingerprint and ida_segment.get_segm_qty():
                return module, fingerprint
        except BaseException:
            idapro.close_database(save=False)
            raise

        # On 9.4 and 9.5 a fresh packed snapshot can load with segments but no root
        # metadata. Saving this incomplete view can damage the packed IDB.
        idapro.close_database(save=False)
        if stamp is None or module or fingerprint or _snapshot_stamp(path) != stamp:
            break
        if attempt == attempts:
            raise EmptySnapshot(f"Empty root metadata in unchanged database {path}")
        time.sleep(EMPTY_SNAPSHOT_BACKOFF)
        if _snapshot_stamp(path) != stamp:
            break
        logger.warning("Missing root metadata after attempt %d, reopening unchanged snapshot: %s", attempt, path)
    raise RuntimeError(f"No valid module name and stored input fingerprint or no segments for {path}")


def _release_analysis_objects():
    """Drop Python-owned SDK wrappers while their database is still open."""
    import gc
    # Do not import plugins during interpreter shutdown. Failure to release
    # one optional resource must not skip the verified database close.
    for module, name in ((sys.modules.get(__package__ + ".ida_mcp.api_python"), "clear_python_contexts"),
                         (sys.modules.get(__package__ + ".masked_xor"), "uninstall"),
                         (gc, "collect")):
        try:
            if module is not None:
                getattr(module, name)()
        except Exception:
            logger.exception("Worker cleanup failed: %s", name)


def _close_verified(idapro, expected=None):
    """Do not repack a view that lost the identity validated on open."""
    save = False
    try:
        import ida_nalt
        from .identity import read_input_fingerprint
        import ida_segment
        identity = (ida_nalt.get_root_filename(), read_input_fingerprint())
        save = bool((identity[0] or "").strip() and identity[1] and ida_segment.get_segm_qty()
                    and (expected is None or identity == expected))
    except Exception:
        logger.exception("Could not verify the root at shutdown")
    if not save:
        logger.error("Missing or changed database identity at shutdown. Leaving the packed database untouched.")
        logger.info("shutdown-stage=discard")
        idapro.close_database(save=False)
        return False
    logger.info("shutdown-stage=native-close")
    idapro.close_database()
    logger.info("shutdown-stage=native-returned")
    return True


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Headless idalib MCP worker (one binary per process)"
    )
    parser.add_argument("--host", type=str, default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--unsafe", action="store_true",
                        help="Enable unsafe / destructive tools")
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument("input_path", type=Path, help="Binary or IDB to open")

    args = parser.parse_args()

    # --- Configure logging ---------------------------------------------------
    log_level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="[idalib-worker %(process)d] %(levelname)s %(message)s",
    )

    # --- Validate input path before heavy imports ----------------------------
    if not args.input_path.exists():
        logger.error("File not found: %s", args.input_path)
        sys.exit(1)

    # --- Initialize idalib (must happen before any ida_* import) -------------
    try:
        import idapro  # noqa: F401 — side-effect: initialises headless IDA
    except ImportError:
        logger.error(
            "The 'idapro' package is not installed in this Python (%s). "
            "Install it or point --idalib-python at the correct interpreter.",
            sys.executable,
        )
        sys.exit(1)

    # Suppress console noise unless verbose
    idapro.enable_console_messages(args.verbose)

    # --- Open the database ---------------------------------------------------
    resolved = args.input_path.resolve()
    import os
    evidence = os.environ.pop("IDA_AUTO_MCP_OPEN_EVIDENCE", None)

    def record_failure(exc):
        # Persistent workers have no stderr pipe. Preserve observations made
        # inside the failing process, before any locks are released on exit.
        if not evidence:
            return
        try:
            import json
            import ida_kernwin
            reason = str(exc).partition("Database initialization failed. ")[2].partition(":")[0]
            info = dict(pid=os.getpid(), version=ida_kernwin.get_kernel_version(),
                        reason=reason.replace(" ", "_") or "undetermined",
                        detail=str(exc)[-1000:], native_status=4)
            with open(evidence, "x", encoding="utf-8") as stream:
                json.dump(info, stream)
        except Exception:
            logger.debug("Unable to record startup evidence", exc_info=True)

    logger.info("Opening database: %s", resolved)
    try:
        opened_identity = _open_verified(idapro, resolved)
    except PackedConflict as exc:
        record_failure(exc)
        logger.error("%s", exc)
        sys.exit(PACKED_CONFLICT_EXIT)
    except PackedOpenFailure as exc:
        record_failure(exc)
        logger.error("%s", exc)
        sys.exit(PACKED_OPEN_EXIT)
    except EmptySnapshot as exc:
        logger.error("%s", exc)
        sys.exit(EMPTY_SNAPSHOT_EXIT)
    except Exception as exc:
        logger.error("Failed to open database: %s", exc)
        sys.exit(1)

    # --- Import tool package (triggers @tool registration) -------------------
    from ida_auto_mcp.ida_mcp import MCP_SERVER, MCP_UNSAFE  # noqa: E402
    from ida_auto_mcp.ida_mcp import ctree_repairs
    from . import read_generation
    read_generation.start(MCP_SERVER, args.port, opened_identity[1])
    ctree_repairs.restore()
    from ida_auto_mcp import masked_xor
    if masked_xor.enabled():
        masked_xor.install()

    # Gate unsafe tools unless --unsafe.
    MCP_SERVER.allow_unsafe = args.unsafe
    if not args.unsafe:
        for name in list(MCP_UNSAFE):
            MCP_SERVER.tools.methods.pop(name, None)
        if MCP_UNSAFE:
            logger.info("Unsafe tools disabled (start with --unsafe to enable)")

    # --- Clean shutdown -------------------------------------------------------
    # close_database persists the IDB and releases the idalib lock. Register it
    # via atexit so it also runs on normal interpreter exit. On Windows,
    # proc.terminate() maps to TerminateProcess, which kills the process without
    # delivering SIGTERM — so the signal handler alone is not enough there.
    _closed = False

    def _close_db_once():
        nonlocal _closed
        if _closed:
            return
        _closed = True
        logger.info("shutdown-stage=publisher")
        publisher = getattr(MCP_SERVER,"_read_generation",None)
        if publisher:
            publisher.close()
        try:
            logger.info("shutdown-stage=python-cleanup")
            _release_analysis_objects()
            logger.info("shutdown-stage=identity")
            if _close_verified(idapro, opened_identity):
                return
        except Exception:
            logger.exception("Could not close the IDB cleanly")
        raise SystemExit(77)

    atexit.register(_close_db_once)

    def _shutdown(signum, frame):
        logger.info("Received signal %s — shutting down...", signum)
        _close_db_once()
        sys.exit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)
    # Windows: the manager sends CTRL_BREAK_EVENT for graceful shutdown,
    # which arrives as SIGBREAK when the worker shares a Windows console.
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _shutdown)

    # --- Serve ---------------------------------------------------------------
    # Truncated tool output hands back a download URL, and only this process can
    # serve it — the cache lives here, in rpc's module state. Without this the URL
    # keeps rpc's default (port 13337), which nothing listens on.
    from ida_auto_mcp.ida_mcp.rpc import set_download_base_url
    set_download_base_url(f"http://{args.host}:{args.port}")

    logger.info("Serving on %s:%d", args.host, args.port)
    if sys.platform == "win32":
        from .idalib_win_close import watch_for_close
        watch_for_close(MCP_SERVER)
    try:
        MCP_SERVER.serve(host=args.host, port=args.port, background=False, foreground_controls=True)
    finally:
        _close_db_once()


if __name__ == "__main__":
    main()
