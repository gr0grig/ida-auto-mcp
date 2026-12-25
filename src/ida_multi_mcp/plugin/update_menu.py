"""Interactive updater. Only the explicit menu action may display a result."""
from concurrent.futures import Future
import threading

ACTION = "ida-auto-mcp:check-update"
MENU = "Edit/Plugins/"
LABEL = "ida-auto-mcp: Check for updates..."


def message(result):
    version = result["running_version"]
    if result["status"] == "current":
        return f"ida-auto-mcp {version} is already up to date."
    text = f"ida-auto-mcp updated to {version}. The tools in this IDA session are ready."
    if result["restart_server"]:
        text += "\nRestart the central MCP server to load its new code."
    return text


def register(plugin):
    import ida_kernwin as ui

    class UpdateAction(ui.action_handler_t):
        def activate(self, ctx):
            if plugin.update_timer is None:
                _start(plugin, ui)
            return 1

        def update(self, ctx):
            return ui.AST_ENABLE_ALWAYS

    handler = UpdateAction()
    if not ui.register_action(ui.action_desc_t(ACTION, LABEL, handler, None,
                                               "Check GitHub and install a newer ida-auto-mcp release", -1)):
        raise RuntimeError("Cannot register the update action")
    plugin.update_action = handler
    if not ui.attach_action_to_menu(MENU, ACTION, ui.SETMENU_APP):
        ui.unregister_action(ACTION)
        plugin.update_action = None
        raise RuntimeError("Cannot attach the update action to Edit/Plugins")


def unregister(plugin):
    import ida_kernwin as ui
    if plugin.update_timer is not None:
        ui.unregister_timer(plugin.update_timer)
        plugin.update_timer = None
    if plugin.update_action is not None:
        ui.detach_action_from_menu(MENU, ACTION)
        ui.unregister_action(ACTION)
        plugin.update_action = None
    if plugin.update_box is not None:
        plugin.update_box.close()
        plugin.update_box = None


def _show(plugin, text, failed=False):
    from ida_multi_mcp.ida_mcp import compat
    widgets = compat.SDK.qt_widgets()
    box = widgets.QMessageBox()
    box.setWindowTitle("ida-auto-mcp")
    box.setModal(False)
    # Error details can contain server messages. Always display them as plain text.
    import importlib
    core = importlib.import_module(widgets.__package__ + ".QtCore")
    box.setTextFormat(core.Qt.PlainText if hasattr(core.Qt, "PlainText") else core.Qt.TextFormat.PlainText)
    box.setText(text)
    box.setIcon(widgets.QMessageBox.Warning if failed else widgets.QMessageBox.Information)
    box.setStandardButtons(widgets.QMessageBox.Ok)
    plugin.update_box = box
    box.show()
    print(f"[ida-auto-mcp] {text}")


def _start(plugin, ui):
    from ida_multi_mcp import updater
    from ida_multi_mcp.ida_mcp import MCP_SERVER

    listener = MCP_SERVER._http_server
    future = Future()

    def download():
        try:
            future.set_result(updater.prepare("install"))
        except Exception as exc:
            future.set_exception(exc)

    def poll():
        if not future.done():
            return 150
        plugin.update_timer = None
        try:
            if listener is not MCP_SERVER._http_server:
                raise RuntimeError("IDA session changed while downloading. Check again.")
            result = updater.apply("install", future.result(), MCP_SERVER)
            status, failed = message(result), False
        except Exception as exc:
            status, failed = f"Update failed.\n{exc}", True
        try:
            _show(plugin, status, failed)
        except Exception as exc:
            print(f"[ida-auto-mcp] {status} (cannot show result window: {exc})")
        return -1

    plugin.update_timer = ui.register_timer(150, poll)
    if plugin.update_timer is None:
        _show(plugin, "Could not start the update timer.", True)
        return
    threading.Thread(target=download, name="ida-auto-mcp update", daemon=True).start()
