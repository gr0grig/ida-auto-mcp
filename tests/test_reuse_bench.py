"""Run as an isolated headless pytest workload with IDA_REUSE_BENCH=1."""

import json
import os
import statistics
import time

from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark


def source(build, tmp_path, name, size=48):
    path = tmp_path / (name + ".c")
    path.write_text(
        "\n".join(
            f"__declspec(dllexport) unsigned record{i}(unsigned x) {{"
            f"x += {123 + i}; x *= {577 + i * 2}; return x / {i + 3} + (x << 3); }}"
            for i in range(size)
        )
        + f"\n__declspec(dllexport) int extra{name}(void){{return 1;}}",
        encoding="ascii",
    )
    return build(str(path), optimization="/Od")


def test_reuse_bench(build, tmp_path):
    import pytest

    if os.getenv("IDA_REUSE_BENCH") != "1":
        pytest.skip("explicit benchmark only")
    import tiktoken
    from ida_auto_mcp import __version__

    enc = tiktoken.get_encoding("o200k_base")
    baseline = __version__ == "1.52"
    print("RUN", os.getenv("TEST_SDK"), __version__)

    def measure(name, options, rounds=30, expected=None):
        times = []
        for i in range(rounds + 1):
            params = dict(name=name, arguments=dict(options, instance_id=c.instance, max_output_chars=0))
            start = time.perf_counter()
            reply = c.server.server.registry.methods["tools/call"](**params)
            duration = (time.perf_counter() - start) * 1000
            assert not reply["isError"], str(reply)[:500]
            result = reply["structuredContent"]
            if expected:
                expected(result)
            if i:
                times.append(duration)
            else:
                print("COLD", name, round(duration, 2))
        tokens = [
            len(enc.encode_ordinary(json.dumps(params, separators=(",", ":")))),
            sum(len(enc.encode_ordinary(x["text"])) for x in reply["content"]),
        ]
        print(
            name,
            round(statistics.median(times), 2),
            round(sorted(times)[int(0.95 * rounds)], 2),
            tokens,
            flush=True,
        )
        return result

    with live_session(source(build, tmp_path, "A")) as c:
        entries = [c.exports[f"record{i}"] for i in range(48)]
        started = time.perf_counter()
        if baseline:
            assert c.call("name_library", action="export", library="ref", addrs=entries)["exported"] == 48
        else:
            assert (
                c.call(
                    "knowledge_store",
                    collection="ref",
                    reviewer="fixture",
                    addrs=entries,
                    retain_material=True,
                    metadata=False,
                )["stored"]
                == 48
            )
        print("CAPTURE", round((time.perf_counter() - started) * 1000, 2))
        if not baseline:
            assert c.call("name_library", action="export", library="ref", addrs=entries)["exported"] == 48
    with live_session(source(build, tmp_path, "B")) as c:
        entries = [c.exports[f"record{i}"] for i in range(48)]
        c.python(
            "import ida_name\nfor ea in "
            + repr([int(a, 16) for a in entries])
            + ":\n assert ida_name.set_name(ea,'',ida_name.SN_NOWARN)"
        )
        c.call("analysis_wait")
        if baseline:
            result = measure("name_library", dict(library="ref", action="preview"))
            assert len(result["candidates"]) == 48
        else:
            names = measure("knowledge_restore", dict(collection="ref", compact=True))
            assert {a: n for a, n, _ in names["matches"]} == {a: f"record{i}" for i, a in enumerate(entries)}
            result = measure("knowledge_restore", dict(collection="ref", summary=True))
            assert result["totals"]["exact"] == 48, result
        args = dict(queries={"count": 100})
        live = measure("list_funcs", args)
        if not baseline:
            c.call("cache_control", action="configure", enabled=True, measure_tokens=True)
            c.call("analysis_wait")
            assert measure("list_funcs", args) == live
            first = c.call("cache_read", tool="list_funcs", params=args, max_output_chars=0)
            assert first["result"] == live
            delta = measure("cache_read", dict(tool="list_funcs", params=args, if_digest=first["digest"]))
            assert delta["unchanged"]
            stats = c.call("cache_control", action="stats")
            assert (
                stats["process_counts"]["full_output_tokens"] > stats["process_counts"]["delta_output_tokens"]
            )
            print("CACHE", stats)
            # Same-build control to distinguish changes in machine load from changes in matching.
            cases = [
                ("name_library", dict(library="ref", action="preview")),
                ("knowledge_restore", dict(collection="ref", compact=True)),
            ]
            samples = [[], []]
            for i in range(31):
                for j in [1, 0] if i % 2 else [0, 1]:
                    method, opts = cases[j]
                    start = time.perf_counter()
                    response = c.call(method, max_output_chars=0, **opts)
                    elapsed = (time.perf_counter() - start) * 1000
                    observed = (
                        {r["item"]["addr"]: r["item"]["name"] for r in response["candidates"]}
                        if not j
                        else {a: n for a, n, _ in response["matches"]}
                    )
                    assert observed == {a: f"record{k}" for k, a in enumerate(entries)}
                    if i:
                        samples[j].append(elapsed)
            print(
                "ALTERNATING ms median/p95",
                [(round(statistics.median(x), 2), round(sorted(x)[28], 2)) for x in samples],
            )
