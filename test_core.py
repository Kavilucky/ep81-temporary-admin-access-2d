"""Локальные тесты дедлайна, сессий, инвентаризации и API-адаптера на заглушке."""
from copy import deepcopy
from dataclasses import replace
from datetime import datetime,timedelta,timezone
import unittest
from core import Grant,Session,allowed,session_allowed,session_deadline,requires_revocation,token_hash,inventory_diff
from cf_access import DemoEdge,CloudflareAPI,EdgeError

NOW=datetime(2026,12,20,tzinfo=timezone.utc)
END=NOW+timedelta(minutes=10)
G=Grant("g1","contractor@example.invalid",NOW,END,"active")
S=Session("g1",G.subject,END)

class CoreTests(unittest.TestCase):
    def test_active_grant(self):self.assertTrue(allowed(G,G.subject,NOW))
    def test_exact_deadline(self):self.assertFalse(allowed(G,G.subject,END))
    def test_before_start(self):self.assertFalse(allowed(G,G.subject,NOW-timedelta(seconds=1)))
    def test_wrong_subject(self):self.assertFalse(allowed(G,"other@example.invalid",NOW))
    def test_pending_grant(self):self.assertFalse(allowed(replace(G,state="pending"),G.subject,NOW))
    def test_revoking_grant(self):self.assertFalse(allowed(replace(G,state="revoking"),G.subject,NOW))
    def test_revoked_grant(self):self.assertFalse(allowed(replace(G,state="revoked"),G.subject,NOW))
    def test_no_grant(self):self.assertFalse(allowed(None,G.subject,NOW))
    def test_session_valid(self):self.assertTrue(session_allowed(G,S,G.subject,NOW))
    def test_grant_expiry_wins(self):
        self.assertFalse(session_allowed(G,replace(S,expires_at=END+timedelta(minutes=1)),G.subject,END))
    def test_session_expiry_wins(self):
        self.assertFalse(session_allowed(G,replace(S,expires_at=NOW),G.subject,NOW))
    def test_session_revoked(self):self.assertFalse(session_allowed(G,replace(S,revoked=True),G.subject,NOW))
    def test_session_grant_mismatch(self):self.assertFalse(session_allowed(G,replace(S,grant_id="old"),G.subject,NOW))
    def test_session_subject_mismatch(self):self.assertFalse(session_allowed(G,replace(S,subject="other@example.invalid"),G.subject,NOW))
    def test_session_ttl_cap(self):
        self.assertEqual(session_deadline(G,NOW,60),NOW+timedelta(seconds=60))
        self.assertEqual(session_deadline(G,NOW,900),END)
    def test_invalid_ttl(self):
        with self.assertRaises(ValueError):session_deadline(G,NOW,901)
    def test_pending_revoke(self):self.assertTrue(requires_revocation(replace(G,state="pending"),NOW))
    def test_active_before_deadline(self):self.assertFalse(requires_revocation(G,NOW))
    def test_active_expired(self):self.assertTrue(requires_revocation(G,END))
    def test_revoking_retry(self):self.assertTrue(requires_revocation(replace(G,state="revoking"),NOW))
    def test_revoked_no_retry(self):self.assertFalse(requires_revocation(replace(G,state="revoked"),END))
    def test_hash(self):
        self.assertEqual(token_hash("demo-session"),token_hash("demo-session"))
        self.assertNotEqual(token_hash("demo-session"),"demo-session")
    def test_inventory_changes(self):
        expected=[{"kind":"user","identifier":"u1","rights":"read"},{"kind":"user","identifier":"u2","rights":"read"}]
        current=[{"kind":"user","identifier":"u1","rights":"admin"},{"kind":"token","identifier":"t1","rights":"write"}]
        d=inventory_diff(expected,current)
        self.assertEqual((len(d["added"]),len(d["removed"]),len(d["changed"])),(1,1,1))
    def test_inventory_unknown(self):self.assertEqual(inventory_diff([],None)["status"],"unknown")
    def test_inventory_duplicates(self):
        row={"kind":"token","identifier":"t1","rights":"read"}
        with self.assertRaises(ValueError):inventory_diff([row,row],[])

class FakeCloudflare:
    account="a"*32
    app="11111111-1111-4111-8111-111111111111"
    policy="22222222-2222-4222-8222-222222222222"
    hostname="contractor.example.invalid"
    aud="test-audience"
    name="temporary-contractor-demo"
    def __init__(self):
        self.app_row={"id":self.app,"domain":self.hostname,"aud":self.aud,"type":"self_hosted","policies":[{"id":self.policy}]}
        self.policy_row={"id":self.policy,"name":self.name,"decision":"deny","include":[{"email":{"email":G.subject}}],
                         "exclude":[],"require":[],"app_count":1,"reusable":True,"session_duration":"15m"}
        self.calls=[];self.ignore_write=False;self.reject_revoke=False
    def adapter(self):
        return CloudflareAPI(self.account,self.app,self.policy,self.hostname,self.aud,self.name,G.subject,"dummy",self)
    def __call__(self,method,route,body=None):
        self.calls.append((method,route,body))
        if method=="GET":
            return deepcopy(self.policy_row if route.endswith(self.policy) else self.app_row)
        if method=="PUT":
            if not self.ignore_write:self.policy_row.update(body)
            return deepcopy(self.policy_row)
        if method=="POST":
            if self.reject_revoke:raise EdgeError("mock error")
            return {}
        raise AssertionError("unexpected API")

class EdgeTests(unittest.TestCase):
    def test_allow_exact_subject(self):
        c=FakeCloudflare();self.assertTrue(c.adapter().grant()["policy_allowed"])
        self.assertEqual(c.policy_row["decision"],"allow")
        self.assertEqual(c.policy_row["include"],[{"email":{"email":G.subject}}])
    def test_revoke_order(self):
        c=FakeCloudflare();c.policy_row["decision"]="allow"
        result=c.adapter().revoke()
        writes=[x for x in c.calls if x[0]!="GET"]
        self.assertEqual([x[0] for x in writes],["PUT","POST"])
        self.assertTrue(result["revocation_accepted"])
        self.assertTrue(writes[1][1].endswith("/revoke_tokens"))
    def test_wrong_hostname(self):
        c=FakeCloudflare();c.app_row["domain"]="different.example.invalid"
        with self.assertRaises(EdgeError):c.adapter().revoke()
        self.assertTrue(all(x[0]=="GET" for x in c.calls))
    def test_shared_policy(self):
        c=FakeCloudflare();c.policy_row["app_count"]=2
        with self.assertRaises(EdgeError):c.adapter().grant()
        self.assertTrue(all(x[0]=="GET" for x in c.calls))
    def test_general_application_denied(self):
        c=FakeCloudflare();c.app_row["policies"].append({"id":"other"})
        with self.assertRaises(EdgeError):c.adapter().revoke()
    def test_broad_include_denied(self):
        c=FakeCloudflare();c.policy_row["include"]=[{"everyone":{}}]
        with self.assertRaises(EdgeError):c.adapter().grant()
    def test_advanced_policy_not_overwritten(self):
        c=FakeCloudflare();c.policy_row["require"]=[{"group":{"id":"fixture"}}]
        with self.assertRaises(EdgeError):c.adapter().grant()
    def test_initial_open_denied(self):
        c=FakeCloudflare();c.policy_row["decision"]="allow"
        with self.assertRaises(EdgeError):c.adapter().grant()
    def test_readback_failure_no_revoke(self):
        c=FakeCloudflare();c.policy_row["decision"]="allow";c.ignore_write=True
        with self.assertRaises(EdgeError):c.adapter().revoke()
        self.assertFalse(any(x[0]=="POST" for x in c.calls))
    def test_revoke_failure_propagates(self):
        c=FakeCloudflare();c.reject_revoke=True
        with self.assertRaises(EdgeError):c.adapter().revoke()
    def test_demo_no_network(self):
        self.assertEqual(DemoEdge().grant()["mode"],"demo")
        self.assertTrue(DemoEdge().revoke()["revocation_accepted"])

if __name__=="__main__":unittest.main(verbosity=2)
