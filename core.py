"""Чистые правила временного доступа, срока сессии и сверки инвентаризации."""
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib

@dataclass(frozen=True)
class Grant:
    grant_id: str
    subject: str
    starts_at: datetime
    expires_at: datetime
    state: str

@dataclass(frozen=True)
class Session:
    grant_id: str
    subject: str
    expires_at: datetime
    revoked: bool = False

def allowed(grant, subject, now):
    return bool(grant and grant.state=="active" and grant.subject==subject
                and grant.starts_at<=now<grant.expires_at)

def session_allowed(grant, session, subject, now):
    return bool(session and allowed(grant,subject,now) and
                session.grant_id==grant.grant_id and session.subject==subject and
                not session.revoked and now<session.expires_at)

def session_deadline(grant, now, ttl_seconds):
    if not allowed(grant,grant.subject,now) or not 1<=ttl_seconds<=900:
        raise ValueError("Недействительный допуск или TTL")
    return min(grant.expires_at,now+timedelta(seconds=ttl_seconds))

def requires_revocation(grant,now):
    # Незавершенная выдача после сбоя должна завершиться отзывом, а не выдавать доступ повторно.
    return grant.state in ("pending","revoking") or (grant.state=="active" and now>=grant.expires_at)

def token_hash(secret):
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()

def inventory_diff(expected, current):
    """Сравниваем только идентификатор, тип и права; значения токенов не нужны."""
    if expected is None or current is None:
        return {"status":"unknown","added":[],"removed":[],"changed":[]}
    def index(rows):
        table={}
        for row in rows:
            key=(row["kind"],row["identifier"])
            if key in table:raise ValueError("Дублирующийся идентификатор")
            table[key]=row["rights"]
        return table
    a,b=index(expected),index(current)
    def item(key,rights):
        return {"kind":key[0],"identifier":key[1],"rights":rights}
    return {"status":"ok",
            "added":[item(k,b[k]) for k in sorted(b.keys()-a.keys())],
            "removed":[item(k,a[k]) for k in sorted(a.keys()-b.keys())],
            "changed":[{"kind":k[0],"identifier":k[1],"expected":a[k],"actual":b[k]}
                       for k in sorted(a.keys()&b.keys()) if a[k]!=b[k]]}
