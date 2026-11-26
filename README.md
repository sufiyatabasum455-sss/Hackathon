# SentinelOps demo

This is a local, in-memory demonstration of the dashboard, collector scenarios,
incident summaries, and allow-listed metadata delivery. It is not a production
collector, SaaS service, authentication system, or security boundary.

## Run

From this folder, start the standard-library Python server:

```powershell
python app.py
```

Open [http://127.0.0.1:8001](http://127.0.0.1:8001). The server binds to
localhost only. Its state resets when it stops.

Use the scenario buttons to create demo events. Pause ingestion to see approved
metadata accumulate in the local outbox, then resume or retry it. The secret
redaction scenario uses a fake, clearly labeled demo value; do not enter real
credentials. The client-side API key in the JavaScript is a placeholder, not
authentication.
