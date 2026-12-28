import threading
import time

import pytest

from ida_auto_mcp import read_cache as rc


@pytest.fixture
def case(tmp_path,monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR",str(tmp_path))
    generation = ["one"]
    monkeypatch.setattr(rc.read_generation,"current",lambda info,name:generation[0])
    c = rc.ReadCache()
    info = dict(idb_path=str(tmp_path/"local.idb"),pid=11,port=88)
    calls = []
    def fetch():
        calls.append(True)
        return {"structuredContent":{"data":[1,2],"blob":"a"*5000}}
    def run(cache=c,send=fetch,identity=info,event=None):
        return cache.read(identity,dict(name="list_funcs",arguments={}),event,send)
    c.control(None,dict(action="configure",enabled=True))
    return c,generation,run,calls,info


def test_fences_and_shadow(case):
    c,g,run,calls,info = case
    one = run()
    one["structuredContent"]["data"] = []
    assert run()["structuredContent"]["data"]==[1,2] and len(calls)==1
    assert run(identity=dict(info,idb_path="other")) and len(calls)==2
    g[0] = "two"
    assert run() and len(calls)==3
    c.control(None,dict(action="clear"))
    def edit():
        g[0] = "three"
        return dict(structuredContent={"unexpected":True})
    run(send=edit)
    assert c.metrics["discarded"]==1 and run()["structuredContent"]["data"]
    c.control(None,dict(action="verify"))
    run()
    assert run(send=lambda:dict(structuredContent={"different":True}))["structuredContent"]["different"]
    assert c.metrics["mismatch"]==1
    assert not c.control(None,dict(action="status"))["settings"]["enabled"]


def test_corrupt_expire_and_cancel(case,monkeypatch):
    c,g,run,calls,info = case
    c.control(None,dict(action="configure",ttl_sec=1))
    first = run()
    assert run(rc.ReadCache())==first and len(calls)==1
    with rc._db(True) as db:
        db.execute("UPDATE entries SET payload=X'00'")
    assert run(rc.ReadCache())==first and len(calls)==2
    stamp=time.time()
    monkeypatch.setattr(time,"time",lambda:stamp+2)
    assert run()==first and len(calls)==3
    event=threading.Event()
    event.set()
    with pytest.raises(rc.RequestCancelledError):
        run(event=event)
    assert len(calls)==3


def test_bad_result_and_inheritance(case):
    c,g,run,calls,info = case
    class Registry:
        def get_instance(self,_):
            return info
    reg = Registry()
    c.control(reg,dict(action="configure",scope="database",enabled=False))
    run()
    run()
    assert len(calls)==2
    assert c.control(reg,dict(action="inherit",scope="database"))["settings"]["enabled"]
    for flag in ("error","truncated","partial","timed_out","cancelled","unstable_functions"):
        run(send=lambda:dict(structuredContent=[{flag:True}]))
    assert run() and len(calls)==3
    c.control(reg,dict(action="stop"))
    assert not c.control(reg,dict(action="stats"))["disk_entries"]
