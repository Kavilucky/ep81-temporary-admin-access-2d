#!/usr/bin/env python3
"""Ручные действия локального демостенда; файлы токенов не публикуются."""
import argparse,os,json
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.error import HTTPError
p=argparse.ArgumentParser(description=__doc__)
p.add_argument("action",choices=("grant","session","admin","extra","tick","revoke","status"))
p.add_argument("--minutes",type=int,default=1)
p.add_argument("--grant-id")
a=p.parse_args()
root=Path(__file__).resolve().parent
env=dict(line.strip().split("=",1) for line in (root/".env").read_text(encoding="utf-8").splitlines() if "=" in line and not line.lstrip().startswith("#"))
session_file=root/".demo_session.env"
base="http://127.0.0.1:18080";token=env["CONTROLLER_TOKEN"];method="POST";body={}
if a.action=="grant":path="/grant";body={"minutes":a.minutes}
elif a.action=="session":path="/demo/session"
elif a.action=="admin":
    base="http://127.0.0.1:18081";path="/admin";method="GET";token=session_file.read_text(encoding="utf-8").strip()
elif a.action=="extra":path="/demo/extra"
elif a.action=="tick":path="/tick"
elif a.action=="status":path="/status";method="GET"
else:
    if not a.grant_id:p.error("Нужен --grant-id")
    path="/revoke";body={"grant_id":a.grant_id}
req=Request(base+path,method=method,data=json.dumps(body).encode() if method=="POST" else None,
            headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
try:
    with urlopen(req,timeout=90) as r:result=json.load(r)
except HTTPError as e:
    print(f"HTTP {e.code}",e.read().decode("utf-8",errors="replace"))
    raise SystemExit(1)
if a.action=="session":
    secret=result.pop("session")
    flags=os.O_WRONLY|os.O_CREAT|os.O_TRUNC|getattr(os,"O_NOFOLLOW",0)
    with os.fdopen(os.open(session_file,flags,0o600),"w",encoding="utf-8") as f:f.write(secret)
    if os.name!="nt":os.chmod(session_file,0o600)
    result["session"]="Сохранена локально в .demo_session.env"
print(json.dumps(result,ensure_ascii=False,indent=2))
