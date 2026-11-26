"""CICADA Tier-1 collector: real psutil metrics -> allow-listed payload -> local SQLite queue -> retry with backoff -> SaaS API."""
import os, sys, time, json, sqlite3, uuid, hmac, hashlib, socket, datetime
import httpx, psutil
API = os.getenv("CICADA_API", "http://localhost:8000")
KEY = os.getenv("CICADA_API_KEY", "demo-acme-key")           # placeholder; set your own via environment
HKEY = os.getenv("CICADA_HMAC_KEY", "change-me").encode()   # protects pseudonymous IDs
Q = sqlite3.connect(os.getenv("CICADA_QUEUE", "queue.db"))
Q.execute("CREATE TABLE IF NOT EXISTS q(id TEXT PRIMARY KEY, body TEXT, sent INT DEFAULT 0)")

def pseudo():
    return "src_" + hmac.new(HKEY, socket.gethostname().encode(), hashlib.sha256).hexdigest()[:16]

def collect():  # only allow-listed fields; hostname and raw data never leave
    return {"payload_id": "p_" + uuid.uuid4().hex[:12], "source_id": pseudo(),
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(), "category": "metrics", "severity": "info",
            "metrics": {"cpu": psutil.cpu_percent(interval=1), "mem": psutil.virtual_memory().percent,
                        "disk": psutil.disk_usage(os.path.abspath(os.sep)).percent}}

def flush(c):
    for id_, body in Q.execute("SELECT id, body FROM q WHERE sent=0 ORDER BY rowid").fetchall():
        try:
            r = c.post(API + "/api/v1/ingest", content=body, headers={"X-API-Key": KEY, "Content-Type": "application/json"}, timeout=5)
        except httpx.HTTPError:
            return False
        if r.status_code in (200, 201):
            Q.execute("UPDATE q SET sent=1 WHERE id=?", (id_,))      # delivered (duplicates are harmless: API is idempotent)
        elif r.status_code == 422:
            Q.execute("UPDATE q SET sent=2 WHERE id=?", (id_,))      # rejected by policy: never retry
        else:
            return False
        Q.commit()
    return True

def main():
    delay = 1
    with httpx.Client() as c:
        while True:
            p = collect(); Q.execute("INSERT INTO q(id, body) VALUES(?,?)", (p["payload_id"], json.dumps(p))); Q.commit()
            ok = flush(c); delay = 1 if ok else min(delay * 2, 30)
            print("sent" if ok else "buffered; retry in %ss" % delay, flush=True)
            if "--once" in sys.argv: break
            time.sleep(5 if ok else delay)

if __name__ == "__main__":
    main()
