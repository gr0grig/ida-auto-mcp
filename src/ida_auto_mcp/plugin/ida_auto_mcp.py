"""IDA Pro plugin for ida-auto-mcp.

Replaces the original ida_mcp.py plugin loader. Does everything the original
does (starts MCP HTTP server with all 71+ tools) PLUS auto-registers with
the central instance registry for multi-instance support.

The ida_mcp package is bundled with ida-auto-mcp and provides all IDA tools.
"""

import os
import sys
import threading
import time
from pathlib import Path

import idaapi
import ida_kernwin

# Import registration functions (add parent to path for ida_auto_mcp imports)
_pkg_dir = str(Path(__file__).parent.parent.parent)
if _pkg_dir not in sys.path:
    sys.path.append(_pkg_dir)

from ida_auto_mcp.plugin.registration import (  # noqa: E402 - requires the IDA package path above
    register_instance,
    unregister_instance,
    update_heartbeat,
    get_binary_metadata,
)


def _is_gui_runtime() -> bool:
    """Return True when running inside the interactive IDA GUI."""
    checker = getattr(ida_kernwin, "is_idaq", None)
    if checker is None:
        return True
    try:
        return bool(checker())
    except Exception:
        return True


def _load_ida_mcp():
    """Load the ida_mcp package (bundled with ida-auto-mcp).

    Returns:
        Tuple of (MCP_SERVER, IdaMcpHttpRequestHandler, reset_caches)

    Raises:
        ImportError: If ida_mcp package is not available
    """
    from ida_auto_mcp.ida_mcp import MCP_SERVER, IdaMcpHttpRequestHandler
    from ida_auto_mcp.ida_mcp.api_core import reset_caches
    # After an in-place swap, invalidate the active generation on DB changes.
    return MCP_SERVER, IdaMcpHttpRequestHandler, getattr(MCP_SERVER, "reset_caches", reset_caches)


class IdaAutoMcpPlugin(idaapi.plugin_t):
    """IDA plugin that runs MCP server and registers with central registry.

    This plugin replaces the original ida_mcp.py loader. It:
    1. Loads the ida_mcp package (all 71+ tools and 24 resources)
    2. Starts an HTTP server on an OS-assigned port (port 0)
    3. Registers with the central instance registry (~/.ida-mcp/instances.json)
    4. Sends periodic heartbeats
    5. Unregisters on database close or plugin termination
    """

    flags = idaapi.PLUGIN_FIX  # Auto-load on startup
    comment = "Multi-instance MCP server plugin"
    help = "Runs MCP server and registers with ida-auto-mcp"
    wanted_name = "ida-auto-mcp"
    wanted_hotkey = ""

    def __init__(self):
        super().__init__()
        self.mcp_server = None
        self.stop_event = threading.Event()
        self.heartbeat_thread = None
        self.instance_id = None
        self.server_port = None
        self.hooks_installed = False
        self.update_action = self.update_timer = self.update_box = None
        self.startup_ticket = None
        from ida_auto_mcp.gui_startup import OPEN_ENV
        from ida_auto_mcp.manual_reopen import REOPEN_ENV
        self.launch_request = os.environ.pop(OPEN_ENV, None)
        self.reopened = os.environ.pop(REOPEN_ENV, None) == "1"
        self.open_started = None
        self.edit_watch = None

    def init(self):
        """Plugin initialization — install hooks, start if DB already open."""
        if _is_gui_runtime():
            print("[ida-auto-mcp] Plugin loaded (PLUGIN_FIX)")
        else:
            print("[ida-auto-mcp] Plugin loaded (headless mode, server managed externally)")

        # IDA 9.0 SP0 (build 240925) dropped Python API methods that 8.5 added
        # and 9.0 SP1 restored. Say so here rather than letting individual tools
        # fail with an opaque AttributeError halfway through a call.
        try:
            from ida_auto_mcp.ida_mcp import compat

            missing = compat.missing_required_apis()
            if missing:
                print(
                    f"[ida-auto-mcp] WARNING: IDA {idaapi.get_kernel_version()} is missing "
                    f"{', '.join(missing)}. Some tools will fail. "
                    f"If this is IDA 9.0, upgrade to 9.0 SP1 (build 241217) or later."
                )
        except Exception:
            pass  # never block plugin load on the version probe itself

        # Install hooks for database lifecycle events
        self.idb_hooks = IdbHooks(self)
        self.ui_hooks = UiHooks(self)
        self.idb_hooks.hook()
        self.ui_hooks.hook()
        self.hooks_installed = True

        self.install_update_action()
        # If database is already open, start immediately
        if _is_gui_runtime() and not self.launch_request and idaapi.get_input_file_path():
            self.start_server()

        return idaapi.PLUGIN_KEEP

    def install_update_action(self):
        if (_is_gui_runtime() and self.update_action is None
                and hasattr(ida_kernwin, "register_action")):
            from ida_auto_mcp.plugin import update_menu
            try:
                update_menu.register(self)
            except Exception as exc:
                print(f"[ida-auto-mcp] Update action unavailable: {exc}")

    def start_server(self):
        """Start the MCP server with all IDA tools and register with registry."""
        if self.mcp_server and self.mcp_server._running:
            print("[ida-auto-mcp] Server already running")
            return

        print("[ida-auto-mcp] Starting MCP server...")

        # Get binary metadata for registration
        metadata = get_binary_metadata()

        try:
            # Load the ida_mcp package (provides MCP_SERVER with 71+ tools)
            mcp_server, handler_class, reset_caches = _load_ida_mcp()
        except ImportError as e:
            print(f"[ida-auto-mcp] ERROR: ida_mcp package failed to load: {e}")
            print("[ida-auto-mcp] This indicates a broken installation. Reinstall ida-auto-mcp.")
            return

        try:
            # database_inited can precede autoanalysis. Populate on the first query.
            reset_caches()
            from ida_auto_mcp.ida_mcp import ctree_repairs
            ctree_repairs.restore()
            from ida_auto_mcp import masked_xor
            if masked_xor.enabled():
                masked_xor.install()
        except Exception as e:
            print(f"[ida-auto-mcp] Cache init warning: {e}")

        try:
            # Start HTTP server on port 0 (OS-assigned) — key difference from original!
            mcp_server.serve(
                host="127.0.0.1",
                port=0,
                background=True,
                request_handler=handler_class,
            )
            self.mcp_server = mcp_server

            def heartbeat():
                if self.mcp_server is not mcp_server or not mcp_server._running:
                    return -1
                mcp_server.thread_heartbeat()
                return 250

            if ida_kernwin.is_idaq():
                ida_kernwin.register_timer(250, heartbeat)

            # Get the actual port assigned by the OS
            if self.mcp_server._http_server:
                self.server_port = self.mcp_server._http_server.server_address[1]
                print(f"[ida-auto-mcp] Server listening on 127.0.0.1:{self.server_port}")

                # Update download base URL to reflect the actual dynamic port
                from ida_auto_mcp.ida_mcp.rpc import set_download_base_url
                set_download_base_url(f"http://127.0.0.1:{self.server_port}")

                # This endpoint lives only until closebase. Status and cancellation
                # must remain reachable while execute_sync is occupied.
                self.mcp_server._http_server.operation_identity = {
                    "module": metadata["binary_name"], "input_fingerprint": metadata.get("input_fingerprint"),
                    "pid": os.getpid(), "idb_path": metadata["idb_path"],
                }

                if ida_kernwin.is_idaq():
                    from ida_auto_mcp import read_generation
                    read_generation.start(mcp_server, self.server_port, metadata.get("input_fingerprint"), gui=True)

                # Register with central instance registry
                self.instance_id = register_instance(
                    pid=os.getpid(),
                    port=self.server_port,
                    idb_path=metadata["idb_path"],
                    binary_path=metadata["binary_path"],
                    binary_name=metadata["binary_name"],
                    input_fingerprint=metadata.get("input_fingerprint"),
                    arch=metadata["arch"],
                    plugin_version=mcp_server.version,
                    host="127.0.0.1",
                )
                print(f"[ida-auto-mcp] Registered as instance '{self.instance_id}' "
                      f"({metadata['binary_name']})")

                # Start heartbeat thread
                self.stop_event.clear()
                self.heartbeat_thread = threading.Thread(
                    target=self._heartbeat_loop,
                    daemon=True,
                )
                self.heartbeat_thread.start()
            else:
                print("[ida-auto-mcp] Failed to get server port")

        except OSError as e:
            if e.errno in (48, 98, 10048):  # Address already in use
                print("[ida-auto-mcp] Error: Port binding failed")
            else:
                print(f"[ida-auto-mcp] Failed to start server: {e}")
                import traceback
                traceback.print_exc()

    def _heartbeat_loop(self):
        """Send periodic heartbeats to the central registry (every 60s)."""
        while not self.stop_event.is_set():
            try:
                if self.instance_id:
                    update_heartbeat(self.instance_id)
            except Exception as e:
                print(f"[ida-auto-mcp] Heartbeat error: {e}")
            self.stop_event.wait(timeout=60.0)

    def clear_startup(self):
        self.startup_ticket = self.open_started = None
        if self.edit_watch is not None:
            self.edit_watch.unhook()
            self.edit_watch = None

    def stop_server(self):
        """Stop the MCP server and unregister from the central registry."""
        self.clear_startup()
        self.launch_request = None
        if not self.mcp_server:
            return

        print("[ida-auto-mcp] Stopping server...")

        publisher = getattr(self.mcp_server, "_read_generation", None)
        if publisher is not None:
            publisher.close()
            self.mcp_server._read_generation = None

        # Stop heartbeat
        self.stop_event.set()
        if self.heartbeat_thread:
            self.heartbeat_thread.join(timeout=2.0)
            self.heartbeat_thread = None

        # Unregister from central registry
        if self.instance_id:
            try:
                unregister_instance(self.instance_id)
                print(f"[ida-auto-mcp] Unregistered instance '{self.instance_id}'")
            except Exception as e:
                print(f"[ida-auto-mcp] Failed to unregister: {e}")
            self.instance_id = None

        # Stop MCP HTTP server
        if self.mcp_server:
            self.mcp_server.stop()
            self.mcp_server = None

        self.server_port = None

    def run(self, arg):
        """Toggle server on/off when activated via menu or hotkey."""
        if self.mcp_server and self.mcp_server._running:
            self.stop_server()
        else:
            self.start_server()

    def term(self):
        """Plugin termination — cleanup everything."""
        print("[ida-auto-mcp] Plugin terminating")
        if self.update_action is not None:
            from ida_auto_mcp.plugin import update_menu
            update_menu.unregister(self)
        optimizer = sys.modules.get("ida_auto_mcp.masked_xor")
        if optimizer is not None:
            optimizer.uninstall()

        if self.hooks_installed:
            self.idb_hooks.unhook()
            self.ui_hooks.unhook()
            self.hooks_installed = False

        self.stop_server()


class IdbHooks(idaapi.IDB_Hooks):
    """IDB hooks for detecting database close (binary change detection)."""

    def __init__(self, plugin):
        super().__init__()
        self.plugin = plugin

    def _early_edit(self, *args):
        # A plugin registered before us may edit the new database from its
        # own database_inited callback, before we sample the change counter.
        self.plugin.open_started = None
        return 0

    changing_cmt = changing_range_cmt = extra_cmt_changed = _early_edit
    changing_ti = changing_op_ti = changing_op_type = _early_edit
    renamed = byte_patched = savebase = _early_edit

    def closebase(self):
        """Called when database is being closed — stop server and unregister."""
        print("[ida-auto-mcp] Database closing")
        optimizer = sys.modules.get("ida_auto_mcp.masked_xor")
        if optimizer is not None:
            optimizer.uninstall()
        python_api = sys.modules.get("ida_auto_mcp.ida_mcp.api_python")
        if python_api is not None:
            python_api.clear_python_contexts()
        clear = getattr(self.plugin.mcp_server, "clear_python_contexts", None)
        if clear:
            clear()
        sync = sys.modules.get("ida_auto_mcp.ida_mcp.sync")
        clear_history = getattr(sync, "clear_integrity_history", None)
        if clear_history:
            clear_history()
        self.plugin.stop_server()
        return 0


class UiHooks(idaapi.UI_Hooks):
    """UI hooks for detecting database initialization."""

    def __init__(self, plugin):
        super().__init__()
        self.plugin = plugin

    def ready_to_run(self):
        self.plugin.install_update_action()
        return 0

    def initing_database(self):
        self.plugin.clear_startup()
        self.plugin.open_started = time.time_ns()
        return 0

    def preprocess_action(self, name):
        self.plugin.open_started = None
        if isinstance(self.plugin.startup_ticket, dict):
            self.plugin.startup_ticket["edited"] = True
        return 0

    def database_inited(self, is_new_database, idc_script):
        """Called when a new database is initialized — start server."""
        print("[ida-auto-mcp] Database initialized")
        request, self.plugin.launch_request = self.plugin.launch_request, None
        since, self.plugin.open_started = self.plugin.open_started, None
        reopened, self.plugin.reopened = self.plugin.reopened, False
        if _is_gui_runtime():
            if not is_new_database and not idc_script:
                from ida_auto_mcp.gui_startup import defer_empty_open, defer_manual_open
                if request:
                    if defer_empty_open(request, self.plugin):
                        return 0
                elif since and not reopened:
                    try:
                        if defer_manual_open(self.plugin, since):
                            return 0
                    except Exception as exc:
                        self.plugin.clear_startup()
                        print(f"[ida-auto-mcp] Automatic reopen unavailable: {exc}")
            self.plugin.start_server()
        return 0


def PLUGIN_ENTRY():
    """IDA plugin entry point."""
    return IdaAutoMcpPlugin()
