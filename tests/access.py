"""Offline origin integration. Only cfg(test) routes discovery to our loopback port."""
import base64
import concurrent.futures
import json
import os
import secrets
import sqlite3
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from receiver import receiver

issuer="https://synthetic.cloudflareaccess.com"
aud="a"*64
email="test@example.invalid"
header="Cf-Access-Jwt-Assertion"
private={k:rsa.generate_private_key(65537,2048) for k in ("old","new","forged")}
def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def jwk(k):
    return dict(kid=k,kty="RSA",alg="RS256",use="sig",e="AQAB",
                n=b64(private[k].public_key().public_numbers().n.to_bytes(256,"big")))

def token(k="old",kid=None,alg="RS256",omit=None,extra=None,**changes):
    t=int(time.time())
    claims=dict(iss=issuer,aud=aud,sub="person-1",email=email,type="app",iat=t,exp=t+600,nbf=t)
    claims.update(changes)
    if omit:
        claims.pop(omit)
    head=dict(kid=kid or k,alg=alg,typ="JWT")
    head.update(extra or {})
    body=".".join(b64(json.dumps(v).encode()) for v in (head,claims))
    sig=private[k].sign(body.encode(),padding.PKCS1v15(),hashes.SHA256())
    return body+"."+(b64(sig) if alg!="none" else "")

class Keys(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass
    def do_GET(self):
        assert self.path=="/cdn-cgi/access/certs"
        self.server.calls+=1
        data=self.server.data
        if data=="timeout":
            time.sleep(3)
            return
        if data=="drop":
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(data if isinstance(data,bytes) else json.dumps(data).encode())

def wait(f):
    for _ in range(150):
        if f():
            return
        time.sleep(.08)
    raise AssertionError("timed out")

def run(*args,**changes):
    child=subprocess.Popen([exe,"--exact","checks::isolated_server","--nocapture"],cwd=root,
        env=dict(env,LAB_TEST_COMMAND="".join(args),**changes),stdout=log,stderr=log)
    children.append(child)
    return child

def start(**changes):
    global proc,url
    port=root/"port"
    port.unlink(missing_ok=True)
    proc=run(**changes)
    wait(lambda:port.exists() and port.read_text())
    url="http://127.0.0.1:"+port.read_text()+"/mcp"
    assert client.get(url[:-3]+"ready").status_code==200

def stop():
    proc.kill()
    proc.wait()

def invoke(jwt=None,status=200,method="events/list",params=None,headers=()):
    h=list(headers)
    if jwt is not None:
        h.append((header,jwt))
    req=dict(jsonrpc="2.0",method=method,params=params or {})
    if not method.startswith("notifications/"):
        req["id"]=1
    r=client.post(url,headers=h,json=req)
    assert r.status_code==status,(method,status,r.status_code)
    if status==200:
        return r.json()["result"]

create=dict(scenario="access",idempotency_key="key",requested_field="code",delay_seconds=20)
def tool(jwt,name,args):
    return invoke(jwt,method="tools/call",params=dict(name=name,arguments=args))["structuredContent"]

names=["task.information_required","task.completed"]
def sub(jwt,i,remove=False):
    delivery=dict(url="https://receiver.invalid/test",mode="webhook")
    if not remove:
        delivery["secret"]="whsec_"+base64.b64encode(hooks.keys["/test"]).decode()
    return invoke(jwt,method="events/unsubscribe" if remove else "events/subscribe",
        params=dict(name=names[i],arguments=dict(scenario="access"),delivery=delivery))

def advance(ms):
    global clock
    clock+=ms
    (root/"next").write_text(str(clock))
    (root/"next").replace(root/"clock")

def snapshot():
    return list(db.iterdump())

def negatives():
    good=token()
    spoof=[("Authorization","Bearer "+legacy),("Cookie","CF_Authorization="+good),
           ("CF-Access-Authenticated-User-Email",email),("X-Forwarded-For","127.0.0.1")]
    before=snapshot()
    for jwt,h in [(None,[]),(None,spoof),("bad",spoof),(good,[(header,good)]),(good+","+good,[]),(token(pad="a"*8193),[])]:
        invoke(jwt,401,headers=h)
    invoke(good,403,headers=[("Origin","https://invalid.example")])
    invoke(good,403,headers=[("Host","invalid.example")])
    for label,bad,status in [
        ("signature",token("forged",kid="old"),401),
        ("issuer",token(iss=issuer+"/"),401),
        ("audience",token(aud=["other"]),401),
        ("identity",token(email="other@example.invalid"),403)]:
        try:
            invoke(bad,status,method="tools/call",params=dict(name="create_test_task",arguments=create),headers=spoof)
        except AssertionError:
            print("MISSED",label,flush=True)
            raise
    for bad in [token(alg="none"),token(alg="HS256"),token(alg="RS512"),token(iss=[issuer]),
                token(extra={"jku":"https://evil.invalid"}),token(type="org"),token(sub=""),
                token(exp=1),token(nbf=int(time.time())+90),token(iat=int(time.time())+90),
                *[token(omit=c) for c in ("iss","aud","type","exp","iat","sub","email")]]:
        invoke(bad,401)
    assert before==snapshot()
    assert len(invoke(good,headers=spoof)["events"])==2
    print("Access negative controls, no application writes OK")

def exercise():
    for key in ["LAB_CF_ISSUER","LAB_CF_AUDIENCE","LAB_CF_ALLOWED_EMAIL","LAB_AUTH_MODE"]:
        assert run(**{key:""}).wait(timeout=6)!=0
    assert run(LAB_CF_ISSUER=issuer+"@evil.invalid").wait(timeout=6)!=0
    start()
    assert keys.calls==0
    keys.data=b"malformed"
    invoke(token(),503)
    assert keys.calls==1 and client.get(url[:-3]+"ready").status_code==200
    keys.data={"keys":[jwk("old")]}
    advance(31000)
    keys.calls=0
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda _:invoke(token()),range(8)))
    assert keys.calls==1
    negatives()
    for i in range(20):
        invoke(token(kid="unknown"+str(i)),401)
    assert keys.calls==1
    keys.data={"keys":[jwk("new"),jwk("old")]}
    advance(31000)
    invoke(token("new",aud=["other",aud]))
    invoke(token())
    assert keys.calls==2
    keys.data=b"bad"
    advance(31000)
    invoke(token(kid="newer"),503)
    invoke(token(),200)
    assert keys.calls==3
    for bad in [b"bad",{"keys":[]},b"x"*65537,"drop","timeout"]:
        keys.data=bad
        advance(301000)
        invoke(token(),503)
        invoke(token(),503)
    assert keys.calls==8
    keys.data={"keys":[jwk("old")]}
    advance(31000)
    invoke(token())
    invoke(token("new"),401)
    print("JWKS cache, concurrency, rotation, removal, cooldown and outage OK")
    stop()
    # Separate legacy installation for explicit adoption and rollback.
    env["LAB_DB"]=str(root/"legacy.db")
    start(LAB_AUTH_MODE="bearer")
    client.headers["Authorization"]="Bearer "+legacy
    existing=sub(None,0)["id"]
    task=tool(None,"create_test_task",create)
    stop()
    del client.headers["Authorization"]
    assert run().wait(timeout=5)!=0
    assert run("--bind-cloudflare",LAB_TOKEN=secrets.token_hex(24)).wait(timeout=5)!=0
    assert run("--bind-cloudflare").wait(timeout=5)==0
    assert run(LAB_CF_ALLOWED_EMAIL="different@example.invalid").wait(timeout=5)!=0
    assert run(LAB_AUTH_MODE="bearer").wait(timeout=5)!=0
    assert run("--unbind-cloudflare").wait(timeout=5)==0
    start(LAB_AUTH_MODE="bearer")
    client.headers["Authorization"]="Bearer "+legacy
    assert tool(None,"create_test_task",create)==task
    stop()
    del client.headers["Authorization"]
    assert run("--bind-cloudflare").wait(timeout=5)==0
    env.pop("LAB_TOKEN")
    start()
    expires=int(time.time())+5
    first=token(exp=expires)
    init=invoke(first,method="initialize",params=dict(protocolVersion="2025-11-25",capabilities={},clientInfo=dict(name="lab",version="1")))
    assert "events" in init["capabilities"]
    invoke(first,202,method="notifications/initialized")
    assert len(invoke(first,method="tools/list")["tools"])==3
    assert {e["name"] for e in invoke(first)["events"]}==set(names)
    ids=[sub(first,i)["id"] for i in range(2)]
    assert ids[0]==existing
    assert tool(first,"create_test_task",create)==task
    second=tool(first,"create_test_task",dict(create,idempotency_key="second"))
    stop()
    wait(lambda:time.time()>expires+1)
    advance(21000)
    calls=keys.calls
    start()
    wait(lambda:len(hooks.events)==2)
    assert keys.calls==calls
    assert {e[2]["data"]["task_id"] for e in hooks.events}=={task["task_id"],second["task_id"]}
    invoke(first,401)
    other=token(sub="reassigned")
    invoke(other,403,method="tools/call",params=dict(name="get_test_task",arguments={"task_id":task["task_id"]}))
    invoke(token(email="denied@example.invalid"),403,method="events/unsubscribe",
        params=dict(name=names[0],arguments={"scenario":"access"},delivery=dict(mode="webhook",url="https://receiver.invalid/test")))
    with sqlite3.connect(env["LAB_DB"]) as inspect:
        assert inspect.execute("SELECT COUNT(*) FROM subs").fetchone()[0]==2
    inspect.close()
    fresh=token(aud=[aud])
    assert [sub(fresh,i)["id"] for i in range(2)]==ids
    lookup=dict(task_id=second["task_id"])
    waiting=tool(fresh,"get_test_task",lookup)
    reply=dict(**lookup,request_id=waiting["request_id"],idempotency_key="answer",value="synthetic")
    for _ in range(2):
        assert tool(fresh,"provide_information",reply)["state"]=="completed"
    wait(lambda:len(hooks.events)==3)
    assert hooks.events[-1][1]==ids[1] and hooks.events[-1][2]["name"]==names[1]
    assert tool(fresh,"get_test_task",lookup)["result"]=="synthetic"
    for i in range(2):
        assert sub(fresh,i,True)=={}
    third=tool(fresh,"create_test_task",dict(create,idempotency_key="third"))
    advance(21000)
    wait(lambda:tool(fresh,"get_test_task",dict(task_id=third["task_id"]))["state"]=="waiting_for_information")
    time.sleep(1)
    assert len(hooks.events)==3 and not hooks.errors
    print("Explicit legacy binding, rollback, expired JWT restart, renewal and signed round trip OK")

build=subprocess.check_output(["cargo","test","--locked","--no-run","--message-format=json"],text=True)
exe=next(x["executable"] for x in map(json.loads,build.splitlines()) if x.get("executable") and x["target"]["name"]=="mcp-events-lab")
keys=ThreadingHTTPServer(("127.0.0.1",0),Keys)
keys.calls=0
keys.data={"keys":[jwk("old")]}
threading.Thread(target=keys.serve_forever,daemon=True).start()
hooks=receiver()
hooks.keys["/test"]=os.urandom(32)
with tempfile.TemporaryDirectory() as d, httpx.Client(trust_env=False,headers={"Accept":"application/json, text/event-stream","MCP-Protocol-Version":"2025-11-25"},timeout=8) as client:
    root=Path(d)
    clock=int(time.time()*1000)
    advance(0)
    legacy=secrets.token_hex(24)
    env=dict(os.environ,LAB_KEY=base64.b64encode(os.urandom(32)).decode(),LAB_TOKEN=legacy,
        LAB_DB=str(root/"test.db"),LAB_BIND="127.0.0.1:0",LAB_TEST_RECEIVER=str(hooks.server_port),
        LAB_TEST_JWKS=str(keys.server_port),LAB_AUTH_MODE="cloudflare",LAB_CF_ISSUER=issuer,
        LAB_CF_AUDIENCE=aud,LAB_CF_ALLOWED_EMAIL=email)
    db=sqlite3.connect(env["LAB_DB"])
    children=[]
    proc=None
    with (root/"log").open("w") as log:
        try:
            exercise()
        finally:
            for child in children:
                child.kill()
                child.wait()
            db.close()
            keys.shutdown()
            hooks.shutdown()
    logs=(root/"log").read_text()
    assert all(x not in logs for x in (email,legacy,"eyJ","whsec_",env["LAB_KEY"],"receiver.invalid","Bearer "))
