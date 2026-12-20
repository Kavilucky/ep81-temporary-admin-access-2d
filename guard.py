"""Выделенный демонстрационный портал и локальный контроллер временного доступа."""
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from threading import Thread
from urllib.request import Request, urlopen
import hashlib
import hmac
import json
import os
import re
import secrets
import uuid

import jwt
import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from core import Grant, Session, allowed, session_allowed, session_deadline, requires_revocation, token_hash, inventory_diff
from cf_access import DemoEdge, CloudflareAPI, EdgeError

MODE=os.environ.get("EDGE_MODE","demo")
SUBJECT=os.environ.get("CONTRACTOR_EMAIL","contractor@example.invalid").strip().lower()
TOKEN=os.environ.get("CONTROLLER_TOKEN","")
TTL=int(os.environ.get("SESSION_TTL_SEC","300"))
BOT=os.environ.get("TELEGRAM_BOT_TOKEN","")
CHAT=os.environ.get("TELEGRAM_CHAT_ID","")
EDGE=None
JWT_KEYS=None
ISSUER=""
AUD=""

def configure():
    global EDGE,JWT_KEYS,ISSUER,AUD
    if len(TOKEN)<16 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",SUBJECT) or not 1<=TTL<=900:
        raise SystemExit("Проверьте CONTROLLER_TOKEN, CONTRACTOR_EMAIL, SESSION_TTL_SEC")
    if MODE=="demo":
        EDGE=DemoEdge()
    elif MODE=="cloudflare":
        team=os.environ["CF_TEAM"].strip()
        if not re.fullmatch(r"[a-zA-Z0-9-]+",team):
            raise SystemExit("CF_TEAM должен содержать имя команды")
        ISSUER=f"https://{team}.cloudflareaccess.com"
        AUD=os.environ["CF_AUD"]
        JWT_KEYS=jwt.PyJWKClient(ISSUER+"/cdn-cgi/access/certs",timeout=6)
        EDGE=CloudflareAPI(os.environ["CF_ACCOUNT_ID"],os.environ["CF_APP_ID"],os.environ["CF_POLICY_ID"],
                           os.environ["CF_HOSTNAME"],AUD,os.environ["CF_POLICY_NAME"],SUBJECT,os.environ["CF_API_TOKEN"])
    else:
        raise SystemExit("EDGE_MODE только demo или cloudflare")

def connect():return psycopg.connect(row_factory=dict_row)
def now():return datetime.now(timezone.utc)
def grant_from(row):
    return Grant(str(row["grant_id"]),row["subject"],row["starts_at"],row["expires_at"],row["state"]) if row else None

def audit(conn,grant,event,detail=None):
    conn.execute("INSERT INTO audit_log(grant_id,event,detail) VALUES (%s,%s,%s)",(grant,event,Jsonb(detail or {})))

def queue(conn,key,message):
    if BOT and CHAT:
        conn.execute("INSERT INTO notify_outbox(event_key,message) VALUES (%s,%s) ON CONFLICT DO NOTHING",(key,message))

def flush_telegram():
    if not (BOT and CHAT):return "off"
    try:
        with connect() as conn:
            rows=conn.execute("SELECT id,message FROM notify_outbox WHERE sent_at IS NULL ORDER BY id LIMIT 10 FOR UPDATE").fetchall()
            for row in rows:
                req=Request("https://api.telegram.org/bot"+BOT+"/sendMessage",
                    data=json.dumps({"chat_id":CHAT,"text":row["message"]}).encode("utf-8"),
                    headers={"Content-Type":"application/json"})
                with urlopen(req,timeout=6) as res:
                    if json.load(res).get("ok") is not True:raise OSError("telegram rejected")
                conn.execute("UPDATE notify_outbox SET sent_at=now() WHERE id=%s",(row["id"],))
        return "ok"
    except (OSError,ValueError):return "failed_retry"

def revoke_locally(conn,gid,reason):
    conn.execute("UPDATE grants SET state='revoking',edge_status='pending' WHERE grant_id=%s AND state!='revoked'",(gid,))
    conn.execute("UPDATE sessions SET revoked=true WHERE grant_id=%s",(gid,))
    audit(conn,gid,"local_revoke",{"reason":reason})

def issue_grant(minutes):
    if type(minutes) is not int or not 1<=minutes<=480:
        raise ValueError("minutes: целое от 1 до 480")
    gid=str(uuid.uuid4());start=now();deadline=start+timedelta(minutes=minutes)
    with connect() as conn:
        if MODE=="cloudflare" and not conn.execute("SELECT baseline_ready FROM inventory_meta WHERE id=1").fetchone()["baseline_ready"]:
            raise ValueError("Сначала зафиксируйте согласованный эталон")
        if conn.execute("SELECT 1 FROM grants WHERE state IN ('pending','active','revoking')").fetchone():
            raise ValueError("Сначала завершите предыдущий допуск")
        conn.execute("INSERT INTO grants(grant_id,subject,starts_at,expires_at,state) VALUES (%s,%s,%s,%s,'pending')",
                     (gid,SUBJECT,start,deadline))
        audit(conn,gid,"request_grant",{"mode":MODE,"expires_at":deadline.isoformat()})
    try:
        edge=EDGE.grant()
    except EdgeError:
        with connect() as conn:
            revoke_locally(conn,gid,"edge_grant_failed")
            queue(conn,f"grant-error:{gid}",f"{MODE}: выдача не подтверждена, локальный доступ закрыт; ожидается отзыв.")
        return {"grant_id":gid,"state":"revoking","error":"edge_grant_failed"}
    with connect() as conn:
        if now()>=deadline:
            revoke_locally(conn,gid,"deadline_during_grant")
            return {"grant_id":gid,"state":"revoking","error":"expired_during_grant"}
        conn.execute("UPDATE grants SET state='active',edge_status='policy_allow_confirmed' WHERE grant_id=%s",(gid,))
        audit(conn,gid,"grant_active",edge)
    return {"mode":MODE,"grant_id":gid,"subject":SUBJECT,"expires_at":deadline.isoformat(),"state":"active"}

def row_set(rows):
    if not isinstance(rows,list) or len(rows)>1000:raise ValueError("items: до 1000 строк")
    out=[]
    seen=set()
    for r in rows:
        if not isinstance(r,dict) or set(r)!={"kind","identifier","rights"} or r["kind"] not in ("user","token"):
            raise ValueError("Нужны только kind, identifier, rights")
        # Ожидаются идентификаторы учетных записей и ключей, не секреты/токены.
        if any(not isinstance(r[k],str) or not 1<=len(r[k])<=100 or not re.fullmatch(r"[A-Za-z0-9_.:@, /-]+",r[k]) for k in ("identifier","rights")):
            raise ValueError("Некорректные метаданные инвентаризации")
        key=(r["kind"],r["identifier"])
        if key in seen:raise ValueError("Дубликат строки")
        seen.add(key);out.append((r["kind"],r["identifier"],r["rights"]))
    return out

def set_baseline(body):
    if MODE!="cloudflare":raise ValueError("В демо эталон фиксирован")
    rows=row_set(body.get("items"))
    if not rows:raise ValueError("Пустой эталон")
    with connect() as conn:
        if conn.execute("SELECT 1 FROM grants WHERE state IN ('pending','active','revoking')").fetchone():
            raise ValueError("Эталон фиксируется до выдачи допуска")
        conn.execute("DELETE FROM expected_inventory")
        with conn.cursor() as cur:
            cur.executemany("INSERT INTO expected_inventory(kind,identifier,rights) VALUES (%s,%s,%s)",rows)
        conn.execute("UPDATE inventory_meta SET baseline_ready=true WHERE id=1")
        audit(conn,None,"baseline_saved",{"count":len(rows)})
    return {"baseline_ready":True,"count":len(rows)}

def receive_snapshot(body):
    if MODE!="cloudflare":raise ValueError("В демо используется демо-инвентаризация")
    ok=body.get("source_ok")
    if type(ok) is not bool:raise ValueError("source_ok должен быть true/false")
    try:observed=datetime.fromisoformat(body["observed_at"].replace("Z","+00:00"))
    except (KeyError,ValueError,TypeError,AttributeError):raise ValueError("Нужен observed_at UTC ISO 8601") from None
    if observed.tzinfo is None or observed>now():raise ValueError("Некорректное время снимка")
    rows=row_set(body.get("items",[])) if ok else []
    with connect() as conn:
        previous=conn.execute("SELECT observed_at FROM inventory_meta WHERE id=1 FOR UPDATE").fetchone()["observed_at"]
        if previous is not None and observed<=previous:
            raise ValueError("Устаревший или повторный снимок")
        conn.execute("DELETE FROM live_inventory")
        if rows:
            with conn.cursor() as cur:cur.executemany("INSERT INTO live_inventory(kind,identifier,rights) VALUES (%s,%s,%s)",rows)
        conn.execute("UPDATE inventory_meta SET observed_at=%s,source_ok=%s WHERE id=1",(observed,ok))
    return {"received":len(rows),"source_ok":ok}

def inspect_inventory(conn):
    if MODE=="demo":
        expected=conn.execute("SELECT * FROM expected_inventory").fetchall()
        current=conn.execute("SELECT * FROM demo_inventory").fetchall()
    else:
        meta=conn.execute("SELECT * FROM inventory_meta WHERE id=1").fetchone()
        if not meta["baseline_ready"] or not meta["source_ok"] or meta["observed_at"] is None or not timedelta(0)<=now()-meta["observed_at"]<=timedelta(minutes=3):
            return inventory_diff(None,None)
        expected=conn.execute("SELECT * FROM expected_inventory").fetchall()
        current=conn.execute("SELECT * FROM live_inventory").fetchall()
    return inventory_diff(expected,current)

def tick():
    results=[]
    with connect() as conn:
        rows=conn.execute("SELECT * FROM grants WHERE state!='revoked' ORDER BY starts_at FOR UPDATE").fetchall()
        due=[]
        for row in rows:
            g=grant_from(row)
            if requires_revocation(g,now()):
                if g.state!="revoking":revoke_locally(conn,g.grant_id,"deadline_or_incomplete")
                due.append(g.grant_id)
    for gid in due:
        try:
            edge=EDGE.revoke()
        except EdgeError:
            with connect() as conn:
                audit(conn,gid,"edge_revoke_pending")
                queue(conn,f"revoke-error:{gid}",f"{MODE}: локально закрыто; отзыв Access не подтвержден. Будет повтор.")
            results.append({"grant_id":gid,"state":"revoking"})
            continue
        with connect() as conn:
            conn.execute("UPDATE grants SET state='revoked',edge_status='deny_confirmed_revoke_accepted',revoked_at=now() WHERE grant_id=%s AND state='revoking'",(gid,))
            audit(conn,gid,"edge_deny_and_revoke_accepted",edge)
            queue(conn,f"revoked:{gid}",f"{MODE}: локальные сессии закрыты. Политика запрета подтверждена, запрос отзыва токенов принят.")
        results.append({"grant_id":gid,"state":"revoked","edge":edge})
    with connect() as conn:
        diff=inspect_inventory(conn)
        fingerprint=None
        message=None
        if diff["status"]=="unknown":
            fingerprint="unknown"
            message=f"{MODE}: актуальная инвентаризация недоступна. Проверьте источник."
        elif any(diff[k] for k in ("added","removed","changed")):
            fingerprint=hashlib.sha256(json.dumps(diff,sort_keys=True).encode()).hexdigest()
            message=f"{MODE}: обнаружены изменения инвентаризации. Проверьте список пользователей и ключей через /status."
        previous=conn.execute("SELECT last_alert_fingerprint FROM inventory_meta WHERE id=1 FOR UPDATE").fetchone()["last_alert_fingerprint"]
        if fingerprint!=previous:
            if message:queue(conn,"inventory:"+str(uuid.uuid4()),message)
            conn.execute("UPDATE inventory_meta SET last_alert_fingerprint=%s WHERE id=1",(fingerprint,))
        audit(conn,None,"inventory_check",{"status":diff["status"],"added":len(diff["added"]),"removed":len(diff["removed"]),"changed":len(diff["changed"])})
    return {"mode":MODE,"revocations":results,"inventory":diff,"telegram":flush_telegram()}

def issue_session(subject):
    secret=secrets.token_urlsafe(32)
    with connect() as conn:
        row=conn.execute("SELECT * FROM grants WHERE subject=%s AND state='active' FOR UPDATE",(subject,)).fetchone()
        grant=grant_from(row)
        instant=now()
        if not allowed(grant,subject,instant):raise PermissionError("Допуск завершен")
        deadline=session_deadline(grant,instant,TTL)
        conn.execute("INSERT INTO sessions(token_hash,grant_id,subject,expires_at) VALUES (%s,%s,%s,%s)",
                     (token_hash(secret),grant.grant_id,subject,deadline))
        audit(conn,grant.grant_id,"session_created")
    return secret,deadline

def authorize_session(secret,subject):
    if not isinstance(secret,str) or not 24<=len(secret)<=128:return None
    with connect() as conn:
        row=conn.execute("""SELECT g.*,s.subject session_subject,s.grant_id session_grant,s.expires_at session_expires,s.revoked
                         FROM sessions s JOIN grants g ON s.grant_id=g.grant_id WHERE s.token_hash=%s""",(token_hash(secret),)).fetchone()
        if not row:return None
        g=grant_from(row);session=Session(str(row["session_grant"]),row["session_subject"],row["session_expires"],row["revoked"])
        return g if session_allowed(g,session,subject,now()) else None

def verified_identity(header):
    if MODE!="cloudflare" or not header or len(header)>16384:raise PermissionError("JWT необходим")
    try:
        key=JWT_KEYS.get_signing_key_from_jwt(header)
        claims=jwt.decode(header,key.key,algorithms=["RS256"],audience=AUD,issuer=ISSUER,
                          options={"require":["exp","iat","iss","aud","sub","email"]})
    except (jwt.PyJWTError,OSError,ValueError) as e:
        raise PermissionError("JWT не подтвержден") from None
    identity=claims.get("email")
    if not isinstance(identity,str) or identity.lower()!=SUBJECT or claims.get("type","app")!="app":
        raise PermissionError("Личность не соответствует допуску")
    return identity.lower()

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):
        # Не пишем в журнал заголовки, сессионные cookie, URL или токены.
        pass
    def reply(self,obj,status=200,headers=None):
        data=json.dumps(obj,ensure_ascii=False,default=str).encode("utf-8")
        self.send_response(status);self.send_header("Content-Type","application/json; charset=utf-8")
        self.send_header("Content-Length",str(len(data)));self.send_header("Cache-Control","no-store")
        for k,v in (headers or {}).items():self.send_header(k,v)
        self.end_headers();self.wfile.write(data)
    def body(self):
        length=int(self.headers.get("Content-Length","0"))
        if not 0<=length<=262144:raise ValueError("Некорректный размер запроса")
        value=json.loads(self.rfile.read(length)) if length else {}
        if not isinstance(value,dict):raise ValueError("Нужен JSON объект")
        return value

class Controller(Handler):
    def do_GET(self):self.dispatch("GET")
    def do_POST(self):self.dispatch("POST")
    def dispatch(self,method):
        if not hmac.compare_digest(self.headers.get("Authorization","").encode("utf-8"),("Bearer "+TOKEN).encode("utf-8")):
            return self.reply({"error":"unauthorized"},401)
        try:
            body=self.body() if method=="POST" else {}
            if method=="POST" and self.path=="/grant":return self.reply(issue_grant(body.get("minutes")))
            if method=="POST" and self.path=="/tick":return self.reply(tick())
            if method=="POST" and self.path=="/revoke":
                gid=str(uuid.UUID(body["grant_id"]))
                with connect() as conn:
                    row=conn.execute("SELECT state FROM grants WHERE grant_id=%s FOR UPDATE",(gid,)).fetchone()
                    if not row:raise ValueError("Допуск не найден")
                    if row["state"]!="revoked":revoke_locally(conn,gid,"manual")
                return self.reply(tick())
            if method=="POST" and self.path=="/inventory/baseline":return self.reply(set_baseline(body))
            if method=="POST" and self.path=="/inventory/snapshot":return self.reply(receive_snapshot(body))
            if method=="POST" and self.path=="/demo/session" and MODE=="demo":
                secret,deadline=issue_session(SUBJECT)
                return self.reply({"session":secret,"expires_at":deadline})
            if method=="POST" and self.path=="/demo/extra" and MODE=="demo":
                with connect() as conn:
                    conn.execute("INSERT INTO demo_inventory(kind,identifier,rights) VALUES ('token','unapproved-demo-id','write') ON CONFLICT DO NOTHING")
                return self.reply({"mode":"demo","added":"metadata_only"})
            if method=="GET" and self.path=="/status":
                with connect() as conn:
                    grants=conn.execute("SELECT * FROM grants ORDER BY starts_at DESC LIMIT 10").fetchall()
                    return self.reply({"mode":MODE,"grants":grants,"inventory":inspect_inventory(conn)})
            return self.reply({"error":"not_found"},404)
        except PermissionError:return self.reply({"error":"access_denied"},403)
        except (ValueError,TypeError,KeyError):return self.reply({"error":"invalid_request_or_state"},400)
        except psycopg.Error:return self.reply({"error":"database_unavailable"},503)

class Origin(Handler):
    def do_POST(self):
        if self.path!="/session" or MODE!="cloudflare":return self.reply({"error":"not_found"},404)
        try:
            subject=verified_identity(self.headers.get("Cf-Access-Jwt-Assertion"))
            secret,deadline=issue_session(subject)
            cookie="__Host-grant_session="+secret+"; Path=/; Secure; HttpOnly; SameSite=Strict"
            self.send_response(303);self.send_header("Set-Cookie",cookie)
            self.send_header("Location","/admin");self.send_header("Cache-Control","no-store");self.end_headers()
        except PermissionError:return self.reply({"error":"access_denied"},403)
        except psycopg.Error:return self.reply({"error":"database_unavailable"},503)
    def do_GET(self):
        try:
            if self.path=="/" and MODE=="cloudflare":
                subject=verified_identity(self.headers.get("Cf-Access-Jwt-Assertion"))
                with connect() as conn:
                    row=conn.execute("SELECT * FROM grants WHERE subject=%s AND state='active'",(subject,)).fetchone()
                    if not allowed(grant_from(row),subject,now()):raise PermissionError()
                page=b'<!doctype html><title>Temporary access demo</title><form method="post" action="/session"><button>Start limited session</button></form>'
                self.send_response(200);self.send_header("Content-Type","text/html; charset=utf-8");self.send_header("Cache-Control","no-store");self.end_headers();self.wfile.write(page);return
            if self.path!="/admin":return self.reply({"error":"not_found"},404)
            if MODE=="cloudflare":
                subject=verified_identity(self.headers.get("Cf-Access-Jwt-Assertion"))
                cookies=SimpleCookie(self.headers.get("Cookie",""))
                item=cookies.get("__Host-grant_session");secret=item.value if item else ""
            else:
                subject=SUBJECT
                header=self.headers.get("Authorization","")
                secret=header.removeprefix("Bearer ") if header.startswith("Bearer ") else ""
            grant=authorize_session(secret,subject)
            if not grant:raise PermissionError()
            return self.reply({"mode":MODE,"access":"allowed","grant_id":grant.grant_id,"expires_at":grant.expires_at,"panel":"demo_only"})
        except (PermissionError,ValueError,CookieError):return self.reply({"error":"access_denied"},403)
        except psycopg.Error:return self.reply({"error":"database_unavailable"},503)

if __name__=="__main__":
    configure()
    origin=ThreadingHTTPServer(("0.0.0.0",8080),Origin)
    Thread(target=origin.serve_forever,daemon=True).start()
    print("Temporary Access guard:",MODE,"origin 8080, controller 8081")
    HTTPServer(("0.0.0.0",8081),Controller).serve_forever()
