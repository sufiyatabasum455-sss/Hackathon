"""CICADA SaaS tier: authenticated, tenant-scoped, idempotent metadata ingestion (FastAPI + SQLite)."""
import os, re, sqlite3, json, datetime
from typing import Dict, Optional
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, field_validator

# Demo tenant API keys come from the environment; the defaults are placeholders, not real secrets.
def tenants():
    return {os.getenv("CICADA_KEY_ACME", "demo-acme-key"): "acme-demo",
            os.getenv("CICADA_KEY_GLOBEX", "demo-globex-key"): "globex-demo"}

SECRET = re.compile(r"(password\s*[=:]|api[_-]?key\s*[=:]|Bearer\s+\S{8,}|AKIA[0-9A-Z]{12,})", re.I)

class Payload(BaseModel):
    model_config = ConfigDict(extra="forbid")  # allow-list: any unknown/raw field is rejected (422)
    payload_id: str; source_id: str; ts: str; category: str; severity: str
    metrics: Optional[Dict[str, float]] = None
    summary_count: Optional[int] = None
    risk: Optional[str] = None
    redaction_count: Optional[int] = None
    message_redacted: Optional[str] = None

    @field_validator("message_redacted")
    @classmethod
    def no_secrets(cls, v):
        if v and SECRET.search(v):
            raise ValueError("unredacted secret pattern detected")
        return v

def db():
    c = sqlite3.connect(os.getenv("CICADA_DB", "cicada.db"))
    c.execute("""CREATE TABLE IF NOT EXISTS payloads(tenant TEXT, payload_id TEXT, source_id TEXT, ts TEXT,
      category TEXT, severity TEXT, body TEXT, received_at TEXT, PRIMARY KEY(tenant, payload_id))""")
    return c

app = FastAPI(title="CICADA 2026 SaaS API", version="0.1")
app.add_middleware(CORSMiddleware, allow_origins=os.getenv("CICADA_CORS", "*").split(","), allow_methods=["*"], allow_headers=["*"])

def tenant_of(key):
    t = tenants().get(key or "")
    if not t:
        raise HTTPException(401, "invalid or missing API key")
    return t

@app.get("/api/v1/health")
def health():
    return {"status": "ok"}

@app.get("/api/v1/tenants/me")
def me(x_api_key: str = Header(None)):
    return {"tenant": tenant_of(x_api_key)}

@app.post("/api/v1/ingest", status_code=201)
def ingest(p: Payload, x_api_key: str = Header(None)):
    t = tenant_of(x_api_key)
    c = db()
    cur = c.execute("INSERT OR IGNORE INTO payloads VALUES(?,?,?,?,?,?,?,?)",
        (t, p.payload_id, p.source_id, p.ts, p.category, p.severity, p.model_dump_json(exclude_none=True),
         datetime.datetime.now(datetime.timezone.utc).isoformat()))
    c.commit(); c.close()
    return {"status": "accepted" if cur.rowcount else "duplicate", "payload_id": p.payload_id}

@app.get("/api/v1/payloads")
def payloads(x_api_key: str = Header(None), limit: int = Query(50, ge=1, le=500)):
    t = tenant_of(x_api_key)
    c = db()
    rows = c.execute("SELECT body, received_at FROM payloads WHERE tenant=? ORDER BY received_at DESC LIMIT ?", (t, limit)).fetchall()
    c.close()
    return {"tenant": t, "count": len(rows), "items": [dict(json.loads(b), received_at=r) for b, r in rows]}
