"""Check the ordinary binary without registering a subscription."""
import base64
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time

import httpx

build = subprocess.check_output(["cargo","build","--locked","--message-format=json"],text=True)
import json
exe = next(obj["executable"] for obj in map(json.loads,build.splitlines())
           if obj.get("executable") and obj["target"]["name"]=="mcp-events-lab")
with tempfile.TemporaryDirectory() as d:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        bind="127.0.0.1:"+str(sock.getsockname()[1])
    token=secrets.token_hex(24)
    env=dict(os.environ,LAB_AUTH_MODE='bearer',LAB_KEY=base64.b64encode(os.urandom(32)).decode(),LAB_DB="test.db",
             LAB_BIND=bind,LAB_TOKEN=token)
    proc=subprocess.Popen([exe],cwd=d,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    try:
        with httpx.Client(base_url="http://"+bind,trust_env=False) as c:
            for i in range(50):
                try:
                    assert c.get("/ready").status_code==200
                    break
                except httpx.ConnectError:
                    time.sleep(.1)
            assert proc.poll() is None and Path(d,"test.db").exists()
            assert c.post("/mcp").status_code==401
            c.headers.update({"Authorization":"Bearer "+token,"Accept":"application/json, text/event-stream"})
            assert c.post("/mcp",headers={"Origin":"https://example.invalid"}).status_code==403
            r=c.post("/mcp",json=dict(jsonrpc="2.0",id=1,method="events/list"))
            assert len(r.json()["result"]["events"])==2
            assert c.post("/mcp",content=b"{",headers={"Content-Type":"application/json"}).status_code>=400
    finally:
        proc.kill()
        assert token.encode() not in proc.communicate()[0]
print("Normal executable readiness, auth, Origin, malformed input and events/list OK")
