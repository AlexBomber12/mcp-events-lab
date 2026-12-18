"""Run from repo root. Only the Rust test binary has the injected network route."""
import asyncio, base64, json, os, secrets, sqlite3, subprocess, tempfile, time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from receiver import receiver

def wait(check):
    end = time.monotonic()+12
    while time.monotonic()<end:
        if result := check():
            return result
        time.sleep(.08)
    raise AssertionError(check)

async def official():
    async with httpx.AsyncClient(headers=headers, trust_env=False) as client:
        async with streamable_http_client(url, http_client=client) as (r,w,_):
            async with ClientSession(r,w) as session:
                await session.initialize()
                assert {x.name for x in (await session.list_tools()).tools} == {
                    "create_test_task","provide_information","get_test_task"}
                result = await session.call_tool("create_test_task", create)
                assert not result.isError
                return result.structuredContent

def rpc(method, **params):
    r = httpx.post(url,headers=headers,trust_env=False,timeout=10,
        json=dict(jsonrpc="2.0",id=3,method=method,params=params))
    assert r.status_code==200, (r.status_code,r.text[:120])
    return r.json()

def tool(name, args, reject=False):
    r=rpc("tools/call",name=name,arguments=args)
    if reject:
        assert "error" in r or r["result"]["isError"]
        return
    return r["result"]["structuredContent"]

def subscription(path,name,remove=False,**options):
    delivery=dict(mode="webhook",url="https://receiver.invalid"+path)
    if not remove:
        delivery["secret"]="whsec_"+base64.b64encode(s.keys.setdefault(path,os.urandom(32))).decode()
    return rpc("events/unsubscribe" if remove else "events/subscribe", name=name,
        arguments=dict(scenario="lab"), delivery=delivery, **options)

def advance(ms):
    global clock
    clock+=ms
    (root/"new").write_text(str(clock))
    (root/"new").replace(root/"clock")

def start():
    global url,proc
    port=root/"port"
    port.unlink(missing_ok=True)
    proc=subprocess.Popen([exe,"--exact","checks::isolated_server","--nocapture"],
        cwd=root,env=env,stdout=log,stderr=log)
    wait(lambda:port.exists() and port.read_text())
    url=f"http://127.0.0.1:{port.read_text()}/mcp"
    assert httpx.get(url[:-3]+"ready",trust_env=False).status_code==200

def stop():
    proc.kill()
    proc.wait()

def count(table):
    return db.execute("SELECT COUNT(*) FROM "+table).fetchone()[0]

ask,done="task.information_required","task.completed"
create=dict(scenario="lab",requested_field="code",idempotency_key="one")
def exercise():
    start()
    assert httpx.post(url,trust_env=False).status_code==401
    init=rpc("initialize",protocolVersion="2025-11-25",capabilities={},clientInfo={"name":"lab","version":"1"})
    assert "events" in init["result"]["capabilities"]
    assert {e["name"] for e in rpc("events/list")["result"]["events"]}=={ask,done}
    assert subscription("/bad",ask)["error"]["code"]==-32015
    s.keys["/short"]=b"x"
    assert "error" in subscription("/short",ask)
    assert count("subs")==0
    paths=["/work","/dot"]
    ids={(path,name):subscription(path,name,cursor=None)["result"]["id"]
        for path in paths for name in (ask,done)}
    assert len(set(ids.values()))==4 and len(s.challenges)==3
    advance(500)
    assert subscription("/work",ask,ttlMs=None)["result"]["id"]==ids["/work",ask]
    assert len(s.challenges)==3
    subscription("/expired",ask,ttlMs=50)
    subscription("/removed",ask)
    task=asyncio.run(official())
    assert task["state"]=="scheduled"
    stop()
    assert count("tasks")==1 and not s.events
    start()
    with ThreadPoolExecutor(4) as pool:
        assert all(t==task for t in pool.map(lambda _:tool("create_test_task",create),range(4)))
    tool("create_test_task",dict(create,scenario="other"),True)
    tool("create_test_task",dict(create,delay_seconds=99999),True)
    lookup=dict(task_id=task["task_id"])
    tool("get_test_task",dict(task_id="foreign"),True)
    (root/"pause").touch()
    db.execute("BEGIN IMMEDIATE")
    advance(300001)
    time.sleep(1)
    assert not s.events and count("events")==0
    db.rollback()
    wait(lambda:count("events")==1)
    stop()
    assert count("deliveries")==3
    wrong=dict(env,LAB_KEY=base64.b64encode(os.urandom(32)).decode())
    assert subprocess.run(proc.args,cwd=root,env=wrong,stdout=log,stderr=log,timeout=8).returncode!=0
    assert count("attempts")==0
    start()
    for _ in range(2):
        assert subscription("/removed",ask,True)["result"]=={}
    # Inspect the frozen outbox before any delivery. Recompute the exact first signature below.
    raw=db.execute("SELECT body FROM events").fetchone()[0].encode()
    assert json.loads(raw)["data"]["scenario"]=="lab" and not s.events
    assert count("attempts")==0
    (root/"crash").touch()
    (root/"pause").unlink()
    assert proc.wait(timeout=10)==73
    assert len(s.events)==1
    from receiver import valid
    path,_,body,sig,stamp=s.events[0]
    assert valid(s.keys[path],body["eventId"],stamp,raw,sig)
    (root/"crash").unlink()
    advance(11000)
    start()
    wait(lambda:len(s.events)>=3)
    assert len({x[2]["eventId"] for x in s.events})==1
    assert {x[0] for x in s.events}==set(paths)
    for path,sub,event,_,_ in s.events:
        assert ids[path,ask]==sub and event["data"]["task_id"]==task["task_id"]
    waiting=tool("get_test_task",lookup)
    assert waiting["state"]=="waiting_for_information"
    answer=dict(**lookup,request_id=waiting["request_id"],value="synthetic_42",idempotency_key="reply")
    tool("provide_information",dict(answer,request_id="stale"),True)
    old=s.keys["/work"]
    s.keys["/work"]=os.urandom(32)
    for kind in (ask,done):
        assert subscription("/work",kind)["result"]["id"]==ids["/work",kind]
    s.plan["/work"]=[429,500,"drop","timeout",204]
    for _ in range(2):
        assert tool("provide_information",answer)["state"]=="completed"
    tool("provide_information",dict(answer,value="changed"),True)
    wait(lambda:any(x[0]=="/dot" and x[2]["name"]==done for x in s.events))
    for n in range(1,5):
        wait(lambda:db.execute("SELECT outcome FROM attempts WHERE sub=? AND n=?",(ids["/work",done],n)).fetchone() in [("http_error",),("timeout",),("network",)])
        advance(40000)
    wait(lambda:tool("get_test_task",lookup)["deliveries"].get("accepted")==4)
    attempts=[x for x in s.events if x[0]=="/work" and x[2]["name"]==done]
    _,_,_,signature,stamp=attempts[0]
    completed=db.execute("SELECT body FROM events WHERE name=?",(done,)).fetchone()[0].encode()
    assert valid(old,json.loads(completed)["eventId"],stamp,completed,signature)
    assert len(signature.split())==2 and len(attempts[-1][3].split())==1
    assert len(attempts)==5 and len({x[2]["eventId"] for x in attempts})==1
    assert len({x[3] for x in attempts})>1
    assert count("events")==2 and tool("get_test_task",lookup)["result"]=="synthetic_42"
    assert b"receiver.invalid" not in (root/"test.db").read_bytes()
    # First insertion races, then two permanent HTTP failures while ack is locked.
    with ThreadPoolExecutor(4) as pool:
        many=list(pool.map(lambda _:tool("create_test_task",dict(create,idempotency_key="second")),range(4)))
    assert len({x["task_id"] for x in many})==1 and count("tasks")==2
    def lock(status):
        if status==410:
            import threading
            entered=threading.Event()
            def hold():
                conn=sqlite3.connect(root/"test.db")
                conn.execute("BEGIN IMMEDIATE")
                entered.set()
                time.sleep(1.4)
                conn.rollback()
                conn.close()
            threading.Thread(target=hold).start()
            assert entered.wait(3)
    s.before=lock
    s.plan={"/work":[410],"/dot":[413]}
    advance(300001)
    wait(lambda:db.execute("SELECT COUNT(*) FROM deliveries WHERE state='failed'").fetchone()[0]==2)
    advance(100000)
    time.sleep(.8)
    assert db.execute("SELECT COUNT(*) FROM attempts WHERE status in (410,413)").fetchone()[0]==2
    assert len([x for x in s.events if x[2]["data"]["task_id"]==many[0]["task_id"]])==2
    advance(86400001)
    wait(lambda:tool("get_test_task",dict(task_id=many[0]["task_id"]))["state"]=="expired")
    stop()
    headers["Authorization"]="Bearer "+secrets.token_hex(24)
    env["LAB_TOKEN"]=headers["Authorization"][7:]
    start()
    tool("get_test_task",lookup,True)
    tool("provide_information",answer,True)
    assert not s.errors
    print("discovery, disconnect, lock, recovery, fanout, retries, persistence OK")

build=subprocess.check_output(["cargo","test","--no-run","--message-format=json"],text=True)
exe=next(x["executable"] for x in map(json.loads,build.splitlines()) if x.get("executable") and x["target"]["name"]=="mcp-events-lab")
s=receiver()
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    clock=int(time.time()*1000)
    advance(0)
    token=secrets.token_hex(24)
    headers={"Authorization":"Bearer "+token,"Accept":"application/json, text/event-stream","MCP-Protocol-Version":"2025-11-25"}
    env=dict(os.environ,LAB_AUTH_MODE='bearer',LAB_KEY=base64.b64encode(os.urandom(32)).decode(),LAB_TOKEN=token,
        LAB_DB=str(root/"test.db"),LAB_BIND="127.0.0.1:0",LAB_TEST_RECEIVER=str(s.server_port))
    db=sqlite3.connect(root/"test.db",isolation_level=None)
    with (root/"log").open("w") as log:
        try:
            exercise()
        finally:
            stop()
            db.close()
            s.shutdown()
    logs=(root/"log").read_text()
    assert all(x not in logs for x in (token,"synthetic_42","receiver.invalid","whsec_",env["LAB_KEY"]))
