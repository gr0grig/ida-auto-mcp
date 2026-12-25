"""Loaded only in a disposable GUI test profile. Record Qt shows before dismissal."""

import json
import os
from pathlib import Path


def current_desktop():
    import ctypes
    from ctypes import wintypes

    user = ctypes.WinDLL("user32", use_last_error=True)
    user.GetThreadDesktop.restype = wintypes.HANDLE
    handle = user.GetThreadDesktop(ctypes.windll.kernel32.GetCurrentThreadId())
    name = ctypes.create_unicode_buffer(256)
    size = wintypes.DWORD()
    ok = user.GetUserObjectInformationW(
        wintypes.HANDLE(handle), 2, name, ctypes.sizeof(name), ctypes.byref(size)
    )
    return name.value if ok else None


def install():
    import ida_kernwin

    if not ida_kernwin.is_idaq():
        return
    import importlib
    import idaapi
    import ida_typeinf
    from ida_multi_mcp.ida_sdk import select_sdk

    # Both bindings may be installed. Only the binding used by IDA owns the application.
    QtWidgets = select_sdk(idaapi.get_kernel_version(), ida_typeinf).qt_widgets()
    QtCore = importlib.import_module(QtWidgets.__package__ + ".QtCore")

    folder = Path(os.environ["MCP_TEST_DIALOG_DIR"])
    pid = os.getpid()
    log = folder / f"{pid}.jsonl"
    stage = folder / "stage"

    def record(event, **details):
        try:
            name = stage.read_text(encoding="utf-8")
        except OSError:
            name = "startup"
        with log.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(dict(event=event, pid=pid, stage=name, **details)) + "\n")

    probe = None
    detected = False

    class Observer(QtCore.QObject):
        def eventFilter(self, obj, event):
            if event.type() != QtCore.QEvent.Type.Show or not isinstance(obj, QtWidgets.QWidget):
                return False
            if not obj.isWindow():
                return False
            if not obj.isModal() and not isinstance(obj, (QtWidgets.QDialog, QtWidgets.QMessageBox)):
                return False
            nonlocal detected
            if obj is probe:
                detected = True
                return False
            title = obj.windowTitle()
            buttons = [b.text() for b in obj.findChildren(QtWidgets.QAbstractButton)]
            labels = [x.text()[:400] for x in obj.findChildren(QtWidgets.QLabel) if x.text()]
            progress = title == "Please wait..." and buttons in ([], ["Cancel"])
            record("progress" if progress else "dialog", title=title, buttons=buttons, labels=labels[:5], modal=obj.isModal())
            # Observe the real event. Never accept, reject or suppress a dialog.
            return False

    app = QtWidgets.QApplication.instance()
    app._mcp_test_observer = Observer(app)
    # PyQt5 can collect the Python wrapper for an application owned by IDA.
    # Retain it across the large imports performed by a live tool replacement.
    ida_kernwin._mcp_test_app = app
    app.installEventFilter(app._mcp_test_observer)
    if expected := os.getenv("MCP_TEST_DESKTOP"):
        actual = current_desktop()
        if actual != expected:
            record("wrong_desktop", actual=actual, expected=expected)
            return
    # A synthetic Show event exercises the filter without displaying a window.
    probe = QtWidgets.QDialog()
    probe.setModal(True)
    app.sendEvent(probe, QtCore.QEvent(QtCore.QEvent.Type.Show))
    probe.deleteLater()
    probe = None
    record("attached" if detected else "observer_self_test_failed")


if __name__ == "<run_path>":
    install()
