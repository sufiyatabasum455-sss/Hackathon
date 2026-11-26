import os, sys, tempfile
os.environ["CICADA_DB"] = os.path.join(tempfile.mkdtemp(), "t.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from fastapi.testclient import TestClient
from app import app
c = TestClient(app)
A = {"X-API-Key": "demo-acme-key"}; G = {"X-API-Key": "demo-globex-key"}
def pl(i="p1", **kw):
    return {"payload_id": i, "source_id": "src_x", "ts": "2026-11-21T00:00:00Z", "category": "metrics", "severity": "info", **kw}

def test_health(): assert c.get("/api/v1/health").json()["status"] == "ok"
def test_auth_required(): assert c.post("/api/v1/ingest", json=pl()).status_code == 401
def test_ingest_and_duplicate():
    assert c.post("/api/v1/ingest", json=pl("d1"), headers=A).json()["status"] == "accepted"
    assert c.post("/api/v1/ingest", json=pl("d1"), headers=A).json()["status"] == "duplicate"
    assert [i["payload_id"] for i in c.get("/api/v1/payloads", headers=A).json()["items"]].count("d1") == 1
def test_allowlist_rejects_raw_fields():
    assert c.post("/api/v1/ingest", json=pl("r1", raw_log="password=abc"), headers=A).status_code == 422
def test_secret_in_message_rejected():
    assert c.post("/api/v1/ingest", json=pl("s1", message_redacted="password=Hunter2"), headers=A).status_code == 422
def test_tenant_isolation():
    c.post("/api/v1/ingest", json=pl("t1"), headers=A)
    ids = [i["payload_id"] for i in c.get("/api/v1/payloads", headers=G).json()["items"]]
    assert "t1" not in ids and c.get("/api/v1/tenants/me", headers=G).json()["tenant"] == "globex-demo"
