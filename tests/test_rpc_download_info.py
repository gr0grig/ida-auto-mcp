"""Truncated-output metadata must never advertise a URL nobody answers.

The remainder of a truncated result lives in rpc's `_output_cache`, reachable
only over the `/output/<id>.json` route on the process that holds it. A wrong
base URL therefore loses the data rather than merely misaddressing it, so an
unset base URL has to say so instead of guessing a port.
"""

import importlib
import sys
import types
from pathlib import Path

import pytest


@pytest.fixture(scope="module")
def rpc():
    # Load the real RPC module and its bundled zeromcp without running the
    # IDAPython package initializer or installing global SDK mocks at collection.
    name = "_test_download_rpc"
    package = types.ModuleType(name)
    package.__path__ = [str(Path(__file__).resolve().parents[1] / "src" / "ida_multi_mcp" / "ida_mcp")]
    sys.modules[name] = package
    try:
        yield importlib.import_module(f"{name}.rpc")
    finally:
        for key in list(sys.modules):
            if key == name or key.startswith(name + "."):
                del sys.modules[key]


class TestDownloadInfoWithBaseUrl:
    def test_url_and_hint_use_the_configured_base(self, rpc, monkeypatch):
        monkeypatch.setattr(rpc, "_download_base_url", "http://127.0.0.1:54321")

        info = rpc._add_download_info({"data": "x"}, "abc123", 90_000)

        assert info["_download_url"] == "http://127.0.0.1:54321/output/abc123.json"
        assert "curl" in info["_download_hint"]
        assert "_download_error" not in info

    def test_set_download_base_url_strips_trailing_slash(self, rpc, monkeypatch):
        monkeypatch.setattr(rpc, "_download_base_url", None)
        rpc.set_download_base_url("http://127.0.0.1:54321/")

        assert rpc.get_download_base_url() == "http://127.0.0.1:54321"


class TestDownloadInfoWithoutBaseUrl:
    def test_no_url_is_advertised(self, rpc, monkeypatch):
        monkeypatch.setattr(rpc, "_download_base_url", None)

        info = rpc._add_download_info({"data": "x"}, "abc123", 90_000)

        assert "_download_url" not in info
        assert "_download_hint" not in info

    def test_it_says_the_output_is_unreachable(self, rpc, monkeypatch):
        monkeypatch.setattr(rpc, "_download_base_url", None)

        info = rpc._add_download_info({"data": "x"}, "abc123", 90_000)

        assert "_download_error" in info
        assert "90,000" in info["_download_error"]

    def test_output_id_survives_so_the_truncation_is_still_traceable(
        self, rpc, monkeypatch,
    ):
        monkeypatch.setattr(rpc, "_download_base_url", None)

        info = rpc._add_download_info({"data": "x"}, "abc123", 90_000)

        assert info["_output_id"] == "abc123"
        assert info["_output_truncated"] is True
        assert info["_total_chars"] == 90_000
