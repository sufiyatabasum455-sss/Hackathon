
/* ==========================================
   SENTINELOPS - SECURE AIOPS OBSERVABILITY
   Dashboard application
========================================== */

/* ---------- Configuration ---------- */

const API = "";
const LOCAL = "http://127.0.0.1:8001";

const API_KEY = "change-this-demo-key";
const TENANT_ID = "acme-demo";

const REFRESH_INTERVAL = 5000;

const $ = (id) => document.getElementById(id);


/* ---------- Utility Functions ---------- */

// Safely display dynamic values in HTML.
function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, (char) => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[char]);
}


// Format timestamps.
function formatTime(value) {
    if (!value) return "—";

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
        return escapeHTML(value);
    }

    return date.toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit"
    });
}


// Display notification.
function showToast(message) {
    const toast = $("toast");

    if (!toast) return;

    toast.textContent = message;
    toast.classList.add("show");

    clearTimeout(window.toastTimer);

    window.toastTimer = setTimeout(() => {
        toast.classList.remove("show");
    }, 3200);
}


// Display control status.
function setControlMessage(message) {
    const element = $("controlMessage");

    if (element) {
        element.textContent = message;
    }
}


/* ---------- API Functions ---------- */

async function apiGet(url, local = false) {
    const base = local ? LOCAL : API;

    const response = await fetch(base + url);

    if (!response.ok) {
        throw new Error(
            `Request failed (${response.status}): ${await response.text()}`
        );
    }

    return response.json();
}


async function apiPost(url, body = {}, local = false) {
    const base = local ? LOCAL : API;

    const response = await fetch(base + url, {
        method: "POST",

        headers: {
            "Content-Type": "application/json",
            "X-API-Key": API_KEY
        },

        body: JSON.stringify(body)
    });

    if (!response.ok) {
        throw new Error(
            `Request failed (${response.status}): ${await response.text()}`
        );
    }

    return response.json();
}


/* ---------- Dashboard Metrics ---------- */

function updateMetrics(data, collector) {
    $("events").textContent = data.events ?? 0;

    $("sources").textContent = data.sources ?? 0;

    $("incidents").textContent =
        data.open_incidents ?? 0;

    $("high").textContent =
        `${data.high_priority ?? 0} high / critical`;

    $("queue").textContent =
        collector.queue_depth ?? 0;

    $("queueDetail").textContent =
        collector.queue_depth ?? 0;

    $("rawCount").textContent =
        collector.raw_events_local ?? 0;

    $("heartbeat").textContent =
        formatTime(collector.last_heartbeat);

    const status = $("collectorStatus");

    status.textContent =
        collector.status === "online"
            ? "● Online"
            : "● Offline";

    status.className =
        collector.status === "online"
            ? "pill green"
            : "pill red";
}


/* ---------- Local Raw Events ---------- */

function renderRawEvents(events) {
    const container = $("rawList");

    if (!events || events.length === 0) {
        container.innerHTML = `
            <div class="empty">
                No local raw events yet.
            </div>
        `;

        return;
    }

    container.innerHTML = events
        .slice(0, 12)
        .map((event) => `
            <div class="raw-item">

                <b>
                    ${escapeHTML(event.source)}
                    ·
                    ${escapeHTML(event.scenario)}
                </b>

                <small>
                    ${formatTime(event.created_at)}
                    ·
                    ${
                        event.sensitive_detected
                            ? "Sensitive pattern detected locally"
                            : "No sensitive pattern detected"
                    }
                </small>

                <code>
                    ${escapeHTML(event.raw_text)}
                </code>

            </div>
        `)
        .join("");
}


/* ---------- AIOps Incidents ---------- */

function renderIncidents(incidents) {
    const container = $("incidentList");

    if (!incidents || incidents.length === 0) {
        container.innerHTML = `
            <div class="empty">
                No incidents yet. Inject a scenario to see
                detection and correlation.
            </div>
        `;

        return;
    }

    container.innerHTML = incidents.map((incident) => {

        const severity = String(
            incident.severity ?? "low"
        ).toLowerCase();

        const signals = Array.isArray(incident.signals)
            ? incident.signals
            : [];

        const confidence = Math.round(
            Number(incident.confidence ?? 0) * 100
        );

        return `
            <article class="incident-card">

                <div class="incident-top">

                    <div>
                        <h3>
                            ${escapeHTML(incident.title)}
                        </h3>

                        <p>
                            ${escapeHTML(incident.incident_id)}
                            ·
                            ${escapeHTML(incident.source_id)}
                            ·
                            ${incident.event_count ?? signals.length}
                            correlated signal(s)
                        </p>

                        <p>
                            Last seen:
                            ${formatTime(incident.last_seen)}
                        </p>
                    </div>

                    <div>
                        <span class="severity ${escapeHTML(severity)}">
                            ${escapeHTML(severity.toUpperCase())}
                        </span>

                        <p>${confidence}% confidence</p>
                    </div>

                </div>

                <div class="incident-evidence">

                    <b>Likely cause</b>

                    <span>
                        ${escapeHTML(incident.likely_cause)}
                    </span>

                    <b>Supporting signals</b>

                    <span>
                        ${
                            signals.length
                                ? signals.map(escapeHTML).join(" · ")
                                : "No signal details available."
                        }
                    </span>

                </div>

                <div class="recommendation">

                    <b>Recommended action:</b>

                    ${escapeHTML(incident.recommendation)}

                </div>

            </article>
        `;

    }).join("");
}


/* ---------- Egress Audit ---------- */

function renderEgress(events) {
    const container = $("egressList");

    if (!events || events.length === 0) {
        container.innerHTML = `
            <div class="empty">
                No payloads delivered yet.
            </div>
        `;

        $("payload").textContent = JSON.stringify({
            status: "Waiting for first delivery"
        }, null, 2);

        return;
    }

    container.innerHTML = events
        .slice(0, 10)
        .map((event) => `
            <div class="egress-item">

                <b>
                    ${escapeHTML(event.payload_id)}
                </b>

                <small>
                    ${formatTime(event.created_at)}
                    ·
                    ${escapeHTML(event.result)}
                </small>

            </div>
        `)
        .join("");


    // Display the latest delivered metadata payload.
    try {
        const payload = JSON.parse(events[0].payload);

        $("payload").textContent =
            JSON.stringify(payload, null, 2);

    } catch (error) {
        $("payload").textContent =
            "Unable to display payload.";
    }
}


/* ---------- Main Dashboard Refresh ---------- */

let refreshing = false;

async function refreshDashboard() {

    if (refreshing) return;

    refreshing = true;

    try {

        const tenant = encodeURIComponent(TENANT_ID);

        const [
            dashboard,
            incidents,
            telemetry,
            rawEvents,
            collector,
            egress
        ] = await Promise.all([

            apiGet(`/api/dashboard?tenant_id=${tenant}`),

            apiGet(`/api/incidents?tenant_id=${tenant}`),

            apiGet(`/api/telemetry?tenant_id=${tenant}&limit=100`),

            apiGet("/api/local/raw", true),

            apiGet("/api/local/status", true),

            apiGet("/api/local/egress", true)

        ]);

        updateMetrics(dashboard, collector);

        renderRawEvents(rawEvents);

        renderIncidents(incidents);

        renderEgress(egress);

        setControlMessage(
            "Dashboard updated successfully."
        );

    } catch (error) {

        console.error("Dashboard refresh error:", error);

        $("collectorStatus").textContent =
            "● API unavailable";

        $("collectorStatus").className =
            "pill red";

        setControlMessage(
            "Unable to connect. Check that both servers are running."
        );

    } finally {

        refreshing = false;

    }
}


/* ---------- Scenario Injection ---------- */

async function runScenario(name, button) {

    try {

        button.disabled = true;

        button.style.opacity = "0.6";

        setControlMessage(
            `Running ${name} scenario...`
        );

        const result = await apiPost(
            "/api/local/scenario",
            {
                scenario: name
            },
            true
        );

        showToast(
            `${name} scenario injected successfully.`
        );

        setControlMessage(
            result.note || "Scenario completed."
        );

        await refreshDashboard();

    } catch (error) {

        console.error(error);

        showToast(
            `Scenario failed: ${error.message}`
        );

        setControlMessage(
            "Scenario execution failed."
        );

    } finally {

        button.disabled = false;

        button.style.opacity = "1";

    }
}


/* ---------- Pause SaaS Ingestion ---------- */

async function pauseIngestion() {

    try {

        await apiPost(
            "/api/demo/ingest/false"
        );

        setControlMessage(
            "SaaS ingestion paused. New metadata will remain in the local outbox."
        );

        showToast(
            "SaaS ingestion paused."
        );

        await refreshDashboard();

    } catch (error) {

        showToast(
            "Pause failed: " + error.message
        );

    }
}


/* ---------- Resume SaaS Ingestion ---------- */

async function resumeIngestion() {

    try {

        await apiPost(
            "/api/demo/ingest/true"
        );

        await apiPost(
            "/api/local/flush",
            {},
            true
        );

        setControlMessage(
            "SaaS ingestion resumed. Local retry requested."
        );

        showToast(
            "Ingestion resumed."
        );

        await refreshDashboard();

    } catch (error) {

        showToast(
            "Resume failed: " + error.message
        );

    }
}


/* ---------- Retry Outbox ---------- */

async function retryOutbox() {

    try {

        const result = await apiPost(
            "/api/local/flush",
            {},
            true
        );

        setControlMessage(
            `Retry requested. Queue depth: ${result.queue_depth ?? "checking"}`
        );

        showToast(
            "Local outbox retry requested."
        );

        await refreshDashboard();

    } catch (error) {

        showToast(
            "Retry failed: " + error.message
        );

    }
}


/* ---------- UTC Clock ---------- */

function updateClock() {

    const clock = $("clock");

    if (!clock) return;

    clock.textContent =
        "UTC " + new Date()
            .toISOString()
            .slice(11, 19);

}


/* ---------- Event Listeners ---------- */

function initializeDashboard() {

    // Scenario buttons.
    document.querySelectorAll("[data-scenario]")
        .forEach((button) => {

            button.addEventListener("click", () => {

                runScenario(
                    button.dataset.scenario,
                    button
                );

            });

        });


    // Refresh button.
    $("refresh").addEventListener(
        "click",
        refreshDashboard
    );


    // Pause ingestion.
    $("pause").addEventListener(
        "click",
        pauseIngestion
    );


    // Resume ingestion.
    $("resume").addEventListener(
        "click",
        resumeIngestion
    );


    // Retry local outbox.
    $("flush").addEventListener(
        "click",
        retryOutbox
    );


    // Initial dashboard load.
    updateClock();

    refreshDashboard();


    // Automatic updates.
    setInterval(
        updateClock,
        1000
    );

    setInterval(
        refreshDashboard,
        REFRESH_INTERVAL
    );

}


/* ---------- Application Start ---------- */

document.addEventListener(
    "DOMContentLoaded",
    initializeDashboard
);
