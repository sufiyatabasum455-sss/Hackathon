import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


ROOT = Path(__file__).resolve().parent
HOST = "127.0.0.1"
PORT = 8001
TENANT_ID = "acme-demo"
MAX_ITEMS = 100


def now_utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )


SCENARIOS = {
    "cpu": {
        "title": "CPU and memory saturation",
        "severity": "high",
        "confidence": 0.94,
        "source_id": "src-a81f2c",
        "summary": "Resource saturation is correlated with elevated service latency.",
        "signals": ["cpu_utilization=94%", "memory_utilization=91%", "latency_ms=1240"],
        "likely_cause": "A resource-intensive workload is degrading request handling.",
        "recommendation": "Inspect the recent workload and scale or roll back if saturation persists.",
        "raw_text": "cpu=94%; memory=91%; api_latency_ms=1240",
        "sensitive": False,
    },
    "latency": {
        "title": "Network degradation",
        "severity": "high",
        "confidence": 0.89,
        "source_id": "src-53bd10",
        "summary": "Elevated latency coincides with packet loss on the service path.",
        "signals": ["latency_ms=890", "packet_loss=8.2%"],
        "likely_cause": "Network congestion or an unhealthy network path.",
        "recommendation": "Check network-path health and compare packet loss across adjacent services.",
        "raw_text": "latency_ms=890; packet_loss=8.2%; route=demo-edge",
        "sensitive": False,
    },
    "login": {
        "title": "Failed login burst",
        "severity": "medium",
        "confidence": 0.86,
        "source_id": "src-22ce49",
        "summary": "A burst of failed logins was detected; individual identities remain local.",
        "signals": ["failed_logins=37", "window_seconds=60"],
        "likely_cause": "An unusual authentication failure burst requires operator review.",
        "recommendation": "Review authentication controls and rate limits using local security logs.",
        "raw_text": "failed_login user=demo-user; count=37; window_seconds=60",
        "sensitive": False,
    },
    "collector": {
        "title": "Collector heartbeat lost",
        "severity": "critical",
        "confidence": 0.99,
        "source_id": "src-c011ec",
        "summary": "The local collector heartbeat is missing.",
        "signals": ["heartbeat=missing", "collector=collector-acme-01"],
        "likely_cause": "The collector process or its host may be unavailable.",
        "recommendation": "Check the collector host and restore its heartbeat before relying on telemetry.",
        "raw_text": "collector=collector-acme-01; heartbeat=missing",
        "sensitive": False,
    },
    "secret": {
        "title": "Sensitive value detected locally",
        "severity": "low",
        "confidence": 1.0,
        "source_id": "src-6f902a",
        "summary": "A sensitive-pattern match was detected locally; only a redaction summary is eligible for delivery.",
        "signals": ["sensitive_pattern_detected=true", "redaction=applied"],
        "likely_cause": "A test event contained a value matching a sensitive-data pattern.",
        "recommendation": "Confirm the local redaction rule and keep real credentials out of demo data.",
        "raw_text": "Authorization: Bearer demo-secret-not-for-production",
        "sensitive": True,
    },
}


class DemoState:
    def __init__(self):
        self.lock = threading.RLock()
        self.raw_events = []
        self.telemetry = []
        self.incidents = []
        self.egress = []
        self.outbox = []
        self.ingestion_enabled = True
        self.collector_online = True
        self.last_heartbeat = now_utc()
        self.sequence = 0

    def deliver(self, queued_item):
        self.egress.insert(
            0,
            {
                "payload_id": queued_item["payload"]["payload_id"],
                "created_at": now_utc(),
                "result": "accepted",
                "payload": json.dumps(queued_item["payload"], separators=(",", ":")),
            },
        )
        del self.egress[MAX_ITEMS:]


STATE = DemoState()


class DemoHandler(BaseHTTPRequestHandler):
    server_version = "SentinelOpsDemo/1.0"

    def send_json(self, status, value):
        body = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, path, content_type):
        try:
            body = path.read_bytes()
        except OSError:
            self.send_json(500, {"error": "A required demo asset could not be read."})
            return

        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        request = urlsplit(self.path)
        assets = {
            "/": (ROOT / "html code.html", "text/html; charset=utf-8"),
            "/static/styles.css": (ROOT / "style css code.css", "text/css; charset=utf-8"),
            "/static/app.js": (ROOT / "javascript code.js", "text/javascript; charset=utf-8"),
        }

        if request.path in assets:
            path, content_type = assets[request.path]
            self.send_file(path, content_type)
            return

        query = parse_qs(request.query)
        if request.path == "/api/dashboard":
            with STATE.lock:
                priorities = sum(
                    1 for item in STATE.incidents
                    if item["severity"] in ("high", "critical")
                )
                sources = {item["source_id"] for item in STATE.telemetry}
                self.send_json(
                    200,
                    {
                        "events": len(STATE.egress),
                        "sources": len(sources),
                        "open_incidents": len(STATE.incidents),
                        "high_priority": priorities,
                    },
                )
            return

        if request.path == "/api/incidents":
            with STATE.lock:
                self.send_json(200, list(STATE.incidents))
            return

        if request.path == "/api/telemetry":
            try:
                limit = min(max(int(query.get("limit", ["100"])[0]), 0), MAX_ITEMS)
            except ValueError:
                self.send_json(400, {"error": "limit must be an integer."})
                return
            with STATE.lock:
                self.send_json(200, list(STATE.telemetry[:limit]))
            return

        if request.path == "/api/local/raw":
            with STATE.lock:
                self.send_json(200, list(STATE.raw_events))
            return

        if request.path == "/api/local/status":
            with STATE.lock:
                self.send_json(
                    200,
                    {
                        "status": "online" if STATE.collector_online else "offline",
                        "last_heartbeat": STATE.last_heartbeat,
                        "raw_events_local": len(STATE.raw_events),
                        "queue_depth": len(STATE.outbox),
                    },
                )
            return

        if request.path == "/api/local/egress":
            with STATE.lock:
                self.send_json(200, list(STATE.egress))
            return

        self.send_json(404, {"error": "Not found."})

    def do_POST(self):
        request = urlsplit(self.path)
        if request.path == "/api/demo/ingest/false":
            with STATE.lock:
                STATE.ingestion_enabled = False
            self.send_json(200, {"ingestion_enabled": False})
            return

        if request.path == "/api/demo/ingest/true":
            with STATE.lock:
                STATE.ingestion_enabled = True
            self.send_json(200, {"ingestion_enabled": True})
            return

        if request.path == "/api/local/flush":
            with STATE.lock:
                if STATE.ingestion_enabled:
                    pending = list(STATE.outbox)
                    STATE.outbox.clear()
                    for item in pending:
                        STATE.deliver(item)
                self.send_json(
                    200,
                    {
                        "queue_depth": len(STATE.outbox),
                        "delivered": len(pending) if STATE.ingestion_enabled else 0,
                    },
                )
            return

        if request.path == "/api/local/scenario":
            self.handle_scenario()
            return

        self.send_json(404, {"error": "Not found."})

    def handle_scenario(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 16_384:
                self.send_json(400, {"error": "Request body is missing or too large."})
                return
            body = json.loads(self.rfile.read(length))
        except (ValueError, json.JSONDecodeError):
            self.send_json(400, {"error": "Request body must be valid JSON."})
            return

        name = body.get("scenario") if isinstance(body, dict) else None
        scenario = SCENARIOS.get(name)
        if scenario is None:
            self.send_json(400, {"error": "Unknown scenario."})
            return

        with STATE.lock:
            STATE.sequence += 1
            created_at = now_utc()
            event_id = "demo-{0:04d}".format(STATE.sequence)
            if name == "collector":
                STATE.collector_online = False
            elif STATE.collector_online:
                STATE.last_heartbeat = created_at

            raw_event = {
                "event_id": event_id,
                "source": "local-demo-source",
                "scenario": name,
                "created_at": created_at,
                "sensitive_detected": scenario["sensitive"],
                "raw_text": scenario["raw_text"],
            }
            STATE.raw_events.insert(0, raw_event)
            del STATE.raw_events[MAX_ITEMS:]

            incident = {
                "incident_id": "inc-{0:04d}".format(STATE.sequence),
                "title": scenario["title"],
                "severity": scenario["severity"],
                "confidence": scenario["confidence"],
                "source_id": scenario["source_id"],
                "event_count": len(scenario["signals"]),
                "signals": list(scenario["signals"]),
                "last_seen": created_at,
                "likely_cause": scenario["likely_cause"],
                "recommendation": scenario["recommendation"],
            }
            STATE.incidents.insert(0, incident)
            del STATE.incidents[MAX_ITEMS:]

            payload = {
                "payload_id": event_id,
                "tenant_id": TENANT_ID,
                "source_id": scenario["source_id"],
                "scenario": name,
                "severity": scenario["severity"],
                "summary": scenario["summary"],
                "signals": list(scenario["signals"]),
                "occurred_at": created_at,
            }
            # Only this explicit metadata object is ever queued for SaaS delivery.
            STATE.telemetry.insert(0, dict(payload))
            del STATE.telemetry[MAX_ITEMS:]
            queue_item = {"payload": payload}

            if STATE.ingestion_enabled:
                STATE.deliver(queue_item)
                note = "Metadata accepted by the demo SaaS endpoint."
            else:
                STATE.outbox.append(queue_item)
                note = "Ingestion is paused; approved metadata was queued locally."

            self.send_json(
                200,
                {
                    "scenario": name,
                    "note": note,
                    "payload_id": event_id,
                    "queue_depth": len(STATE.outbox),
                },
            )

    def log_message(self, format_string, *args):
        print("{0} - {1}".format(self.log_date_time_string(), format_string % args))


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), DemoHandler)
    print("SentinelOps demo is running at http://{0}:{1}".format(HOST, PORT))
    print("In-memory demo only. Do not use production secrets.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping SentinelOps demo.")
    finally:
        server.server_close()
