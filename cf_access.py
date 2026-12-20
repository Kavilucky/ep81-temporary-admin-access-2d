"""Опциональный адаптер Cloudflare для одного выделенного приложения и одной простой политики."""
import json,re
from urllib.request import Request,urlopen

class EdgeError(RuntimeError):
    pass

class DemoEdge:
    def grant(self):
        return {"mode":"demo","policy_allowed":True}
    def revoke(self):
        return {"mode":"demo","policy_denied":True,"revocation_accepted":True}

class CloudflareAPI:
    def __init__(self,account,app,policy,hostname,aud,policy_name,subject,token,transport=None):
        if not re.fullmatch(r"[0-9a-fA-F]{32}",account):
            raise ValueError("Нужен ID аккаунта")
        for value in (app,policy):
            if not re.fullmatch(r"[0-9a-fA-F-]{36}|[0-9a-fA-F]{32}",value):
                raise ValueError("Нужны ID приложения и политики")
        if not re.fullmatch(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",hostname) or not aud or not policy_name or not token:
            raise ValueError("Не заполнена конфигурация выделенного приложения Access")
        self.account=account;self.app=app;self.policy=policy;self.hostname=hostname
        self.aud=aud;self.policy_name=policy_name;self.subject=subject;self.token=token
        self.transport=transport or self._http

    def _http(self,method,route,body=None):
        req=Request("https://api.cloudflare.com/client/v4"+route,
                    data=json.dumps(body).encode("utf-8") if body is not None else None,
                    headers={"Authorization":"Bearer "+self.token,"Content-Type":"application/json"},method=method)
        try:
            with urlopen(req,timeout=10) as r:
                payload=json.load(r)
        except (OSError,ValueError):
            raise EdgeError("Cloudflare API: сетевой или HTTP-сбой") from None
        if payload.get("success") is not True:
            raise EdgeError("Cloudflare API: действие не подтверждено")
        return payload.get("result")

    @property
    def app_route(self):return f"/accounts/{self.account}/access/apps/{self.app}"
    @property
    def policy_route(self):return f"/accounts/{self.account}/access/policies/{self.policy}"

    def preflight(self):
        app=self.transport("GET",self.app_route)
        policy=self.transport("GET",self.policy_route)
        if not isinstance(app,dict) or not isinstance(policy,dict):
            raise EdgeError("Не удалось получить состояние Access")
        attached=app.get("policies") or []
        if (app.get("id")!=self.app or app.get("domain")!=self.hostname or app.get("aud")!=self.aud
            or app.get("type")!="self_hosted" or len(attached)!=1 or attached[0].get("id")!=self.policy
            or app.get("options_preflight_bypass")):
            raise EdgeError("Приложение не соответствует выделенному тестовому контуру")
        if (policy.get("id")!=self.policy or policy.get("name")!=self.policy_name
            or policy.get("app_count")!=1 or policy.get("reusable") is not True
            or policy.get("include")!=[{"email":{"email":self.subject}}]
            or policy.get("exclude") or policy.get("require")
            or policy.get("decision") not in ("allow","deny")
            or policy.get("approval_required") or policy.get("purpose_justification_required")
            or policy.get("isolation_required") or policy.get("mfa_config")
            or policy.get("approval_groups") or policy.get("connection_rules")):
            raise EdgeError("Политика не является простой выделенной политикой подрядчика")
        return policy

    def set_decision(self,decision):
        policy=self.preflight()
        # PUT заменяет политику. Используем только выделенную минимальную политику,
        # не перезаписываем политики с дополнительными ограничениями.
        short_sessions={"15m","15m0s","900s"}
        if policy["decision"]!=decision or policy.get("session_duration") not in short_sessions:
            body={"name":self.policy_name,"decision":decision,
                  "include":[{"email":{"email":self.subject}}],
                  "exclude":[],"require":[],"session_duration":"15m"}
            self.transport("PUT",self.policy_route,body)
        confirmed=self.preflight()
        if confirmed["decision"]!=decision or confirmed.get("session_duration") not in short_sessions:
            raise EdgeError("Политика не подтверждена повторным чтением")

    def grant(self):
        if self.preflight()["decision"]!="deny":
            raise EdgeError("Начальная выделенная политика должна быть закрыта")
        self.set_decision("allow")
        return {"mode":"cloudflare","policy_allowed":True}

    def revoke(self):
        # Сначала исключаем повторный вход, затем отзываем все токены
        # исключительно выделенного приложения. Ответ 202 означает принятие запроса.
        self.set_decision("deny")
        self.transport("POST",self.app_route+"/revoke_tokens")
        return {"mode":"cloudflare","policy_denied":True,"revocation_accepted":True}
