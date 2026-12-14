const API = {
    health: "/health",
    status: "/status",
    alerts: "/alerts?limit=100",
    events: "/events?limit=100",
    processes: "/processes?limit=30",
    topFiles: "/top-files?limit=10",
    entropy: "/entropy?limit=50"
};

const REFRESH_INTERVAL = 5000;

const SIGNALS = [
    { id: "rapid_modification", label: "Rapid File Modification" },
    { id: "rapid_encryption", label: "Rapid Encryption" },
    { id: "mass_rename", label: "Mass File Renaming" },
    { id: "extension_changes", label: "Extension Changes" },
    { id: "high_entropy", label: "High File Entropy" },
    { id: "cpu_spike", label: "CPU Spike" },
    { id: "unknown_program", label: "Unknown Program" }
];

function getElement(id) {
    return document.getElementById(id);
}

function setText(id, value) {
    const element = getElement(id);

    if (element) {
        element.textContent = value;
    }
}

function formatDate(timestamp) {
    if (!timestamp) {
        return "Unknown";
    }

    const date = new Date(timestamp);

    if (Number.isNaN(date.getTime())) {
        return "Unknown";
    }

    return date.toLocaleString();
}

function formatTime(timestamp) {
    if (!timestamp) {
        return "--:--:--";
    }

    const date = new Date(timestamp);

    if (Number.isNaN(date.getTime())) {
        return "--:--:--";
    }

    return date.toLocaleTimeString();
}

async function fetchAPI(endpoint) {
    const response = await fetch(endpoint, {
        method: "GET",
        headers: {
            "Accept": "application/json"
        },
        cache: "no-store"
    });

    if (!response.ok) {
        throw new Error(
            `API request failed: ${response.status} ${response.statusText}`
        );
    }

    return await response.json();
}

// Connection status

function updateConnectionStatus(connected) {
    const label = getElement("connection-label");
    const statusDot = document.querySelector(".connection-status .status-dot");
    const sidebarDot = document.querySelector(".system-status .status-dot");

    if (label) {
        label.textContent = connected ? "API Connected" : "API Disconnected";
    }

    if (label) {
        label.style.color = connected ? "#35D69A" : "#FF5F6D";
    }

    [statusDot, sidebarDot].forEach(dot => {
        if (dot) {
            dot.style.background = connected ? "#35D69A" : "#FF5F6D";
            dot.style.boxShadow = connected
                ? "0 0 10px rgba(53, 214, 154, 0.5)"
                : "0 0 10px rgba(255, 95, 109, 0.5)";
        }
    });
}

// Threat overview

function renderThreatStatus(data) {
    const score = Number(data.threat_score) || 0;
    const level = data.threat_level || "Unknown";

    setText("threat-score", score);
    setText("threat-level", level);

    const levelElement = getElement("threat-level");

    if (levelElement) {
        levelElement.className = "";

        if (level === "Critical") {
            levelElement.classList.add("level-critical");
        } else if (level === "Warning") {
            levelElement.classList.add("level-warning");
        } else {
            levelElement.classList.add("level-normal");
        }
    }

    const progress = getElement("threat-progress");

    if (progress) {
        progress.style.width = `${Math.min(100, Math.max(0, score))}%`;

        if (level === "Critical") {
            progress.style.background = "#FF5F6D";
        } else if (level === "Warning") {
            progress.style.background = "#FFB454";
        } else {
            progress.style.background = "#00D9C0";
        }
    }

    const descriptions = {
        Normal: "No dangerous activity detected in the current window",
        Warning: "Suspicious activity detected",
        Critical: "Critical threat signals detected"
    };

    setText(
        "threat-description",
        descriptions[level] || "Threat status received from API"
    );

    const windowSeconds = Number(data.monitoring_window_seconds);

    if (Number.isFinite(windowSeconds)) {
        setText("window-duration", `${windowSeconds} seconds`);
    }

    renderSignals(data.triggered_signals || []);
}

// Detection signals

function renderSignals(triggeredSignals) {
    const container = getElement("signals-list");

    if (!container) {
        return;
    }

    container.replaceChildren();

    SIGNALS.forEach(signal => {
        const triggered = triggeredSignals.includes(signal.id);

        const item = document.createElement("div");
        item.className = triggered
            ? "signal-item triggered"
            : "signal-item";

        const indicator = document.createElement("span");
        indicator.className = "signal-indicator";

        const label = document.createElement("span");
        label.textContent = signal.label;

        const status = document.createElement("span");
        status.textContent = triggered ? "TRIGGERED" : "CLEAR";

        item.append(indicator, label, status);
        container.appendChild(item);
    });

    if (triggeredSignals.length === 0) {
        const note = document.createElement("p");
        note.className = "chart-note";
        note.textContent = "No detection signals triggered in the current window.";
        container.appendChild(note);
    }
}

// Security alerts

function renderAlerts(alerts) {
    const tbody = getElement("alerts-table");

    if (!tbody) {
        return;
    }

    tbody.replaceChildren();

    const validAlerts = Array.isArray(alerts) ? alerts : [];

    setText("alert-count", `${validAlerts.length} ALERTS`);

    const activeCount = validAlerts.filter(
        alert => !alert.acknowledged
    ).length;

    setText("active-alerts", activeCount);

    if (validAlerts.length === 0) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 5;
        cell.className = "empty-state";
        cell.textContent = "No security alerts recorded.";

        row.appendChild(cell);
        tbody.appendChild(row);
        return;
    }

    validAlerts.forEach(alert => {
        const row = document.createElement("tr");

        const severityCell = document.createElement("td");
        const severity = document.createElement("span");

        const severityName = String(alert.severity || "Unknown");
        severity.className = "severity severity-" +
            severityName.toLowerCase();

        severity.textContent = severityName;
        severityCell.appendChild(severity);

        const messageCell = document.createElement("td");
        messageCell.textContent = alert.message || "No message";

        const fileCell = document.createElement("td");
        fileCell.textContent = alert.file_path || "Not specified";

        const timeCell = document.createElement("td");
        timeCell.textContent = formatDate(alert.timestamp);

        const statusCell = document.createElement("td");
        statusCell.textContent = alert.acknowledged
            ? "Acknowledged"
            : "Unacknowledged";

        statusCell.className = alert.acknowledged
            ? "acknowledged"
            : "unacknowledged";

        row.append(
            severityCell,
            messageCell,
            fileCell,
            timeCell,
            statusCell
        );

        tbody.appendChild(row);
    });
}

// File activity

function renderEvents(events) {
    const tbody = getElement("events-table");

    if (!tbody) {
        return;
    }

    tbody.replaceChildren();

    const validEvents = Array.isArray(events) ? events : [];

    setText("recent-events", validEvents.length);
    setText("event-count", `${validEvents.length} EVENTS`);

    if (validEvents.length === 0) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 4;
        cell.className = "empty-state";
        cell.textContent = "No file-system events recorded.";

        row.appendChild(cell);
        tbody.appendChild(row);
        return;
    }

    validEvents.forEach(event => {
        const row = document.createElement("tr");

        const eventCell = document.createElement("td");
        eventCell.textContent = event.event_type || "Unknown";

        const fileCell = document.createElement("td");
        fileCell.textContent = event.file_path || "Unknown";

        const previousCell = document.createElement("td");
        previousCell.textContent = event.previous_path || "—";

        const timeCell = document.createElement("td");
        timeCell.textContent = formatDate(event.timestamp);

        row.append(
            eventCell,
            fileCell,
            previousCell,
            timeCell
        );

        tbody.appendChild(row);
    });
}

// CPU and entropy chart placeholders.
// Actual data endpoints will be integrated in a later step.


function renderCPUChart(processes) {
    const canvas = getElement("cpu-chart");
    const note = getElement("cpu-note");

    if (!canvas) return;

    const context = canvas.getContext("2d");
    const rect = canvas.getBoundingClientRect();
    const width = Math.max(250, rect.width);
    const height = Math.max(150, rect.height);
    const ratio = window.devicePixelRatio || 1;

    canvas.width = width * ratio;
    canvas.height = height * ratio;

    context.setTransform(ratio, 0, 0, ratio, 0, 0);
    context.clearRect(0, 0, width, height);

    const validProcesses = processes.filter(
        process => Number.isFinite(Number(process.cpu_percent))
    ).slice(0, 10);

    if (validProcesses.length === 0) {
        if (note) {
            note.textContent = "No CPU utilization records available.";
        }
        return;
    }

    const left = 38;
    const right = 12;
    const top = 12;
    const bottom = 35;
    const chartWidth = width - left - right;
    const chartHeight = height - top - bottom;

    context.font = "10px Inter, sans-serif";
    context.textAlign = "right";
    context.fillStyle = "#8993A5";
    context.strokeStyle = "#30394A";
    context.lineWidth = 1;

    [0, 25, 50, 75, 100].forEach(value => {
        const y = top + chartHeight * (1 - value / 100);

        context.beginPath();
        context.moveTo(left, y);
        context.lineTo(width - right, y);
        context.stroke();

        context.fillText(String(value), left - 8, y + 3);
    });

    const slotWidth = chartWidth / validProcesses.length;
    const barWidth = Math.max(5, slotWidth * 0.55);

    validProcesses.forEach((process, index) => {
        const value = Math.max(
            0,
            Math.min(100, Number(process.cpu_percent))
        );

        const barHeight = chartHeight * value / 100;
        const x = left + index * slotWidth + (slotWidth - barWidth) / 2;
        const y = top + chartHeight - barHeight;

        context.fillStyle = "#00D9C0";
        context.fillRect(x, y, barWidth, barHeight);

        context.fillStyle = "#8993A5";
        context.textAlign = "center";

        const name = String(process.process_name || "Process")
            .slice(0, 7);

        context.save();
        context.translate(x + barWidth / 2, height - 8);
        context.rotate(-0.35);
        context.fillText(name, 0, 0);
        context.restore();
    });

    if (note) {
        note.textContent =
            `Showing ${validProcesses.length} recent process records.`;
    }
}


function renderTopFiles(files) {
    const tbody = getElement("top-files-table");

    if (!tbody) return;

    tbody.replaceChildren();

    const validFiles = Array.isArray(files) ? files : [];

    setText("top-files-count", `${validFiles.length} FILES`);

    if (validFiles.length === 0) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 3;
        cell.className = "empty-state";
        cell.textContent = "No modified files recorded.";

        row.appendChild(cell);
        tbody.appendChild(row);
        return;
    }

    validFiles.forEach((file, index) => {
        const row = document.createElement("tr");

        const rankCell = document.createElement("td");
        rankCell.textContent = `#${index + 1}`;

        const pathCell = document.createElement("td");
        pathCell.textContent = file.file_path || "Unknown";

        const countCell = document.createElement("td");
        countCell.textContent = file.modification_count ?? 0;

        row.append(rankCell, pathCell, countCell);
        tbody.appendChild(row);
    });
}



function renderEntropyChart(records) {
    const canvas = getElement("entropy-chart");
    const note = getElement("entropy-note");

    if (!canvas) return;

    const context = canvas.getContext("2d");
    const rect = canvas.getBoundingClientRect();

    const width = Math.max(250, rect.width);
    const height = Math.max(150, rect.height);
    const ratio = window.devicePixelRatio || 1;

    canvas.width = width * ratio;
    canvas.height = height * ratio;

    context.setTransform(ratio, 0, 0, ratio, 0, 0);
    context.clearRect(0, 0, width, height);

    const validRecords = (Array.isArray(records) ? records : [])
        .filter(record =>
            Number.isFinite(Number(record.entropy))
        )
        .slice(-50);

    if (validRecords.length === 0) {
        if (note) {
            note.textContent = "No entropy measurements recorded yet.";
        }
        return;
    }

    const left = 38;
    const right = 12;
    const top = 12;
    const bottom = 30;

    const chartWidth = width - left - right;
    const chartHeight = height - top - bottom;

    context.font = "10px Inter, sans-serif";
    context.textAlign = "right";
    context.fillStyle = "#8993A5";
    context.strokeStyle = "#30394A";
    context.lineWidth = 1;

    // Draw horizontal grid lines and labels.
    [0, 2, 4, 6, 8].forEach(value => {
        const y = top + chartHeight * (1 - value / 8);

        context.beginPath();
        context.moveTo(left, y);
        context.lineTo(width - right, y);
        context.stroke();

        context.fillText(String(value), left - 8, y + 3);
    });

    const points = validRecords.map((record, index) => {
        const value = Math.max(
            0,
            Math.min(8, Number(record.entropy))
        );

        const x = validRecords.length === 1
            ? left + chartWidth / 2
            : left + (index / (validRecords.length - 1)) * chartWidth;

        const y = top + chartHeight * (1 - value / 8);

        return { x, y, value };
    });

    // Draw entropy line.
    context.beginPath();

    points.forEach((point, index) => {
        if (index === 0) {
            context.moveTo(point.x, point.y);
        } else {
            context.lineTo(point.x, point.y);
        }
    });

    context.strokeStyle = "#00D9C0";
    context.lineWidth = 2;
    context.stroke();

    // Draw measurement points.
    points.forEach(point => {
        context.beginPath();
        context.arc(point.x, point.y, 3, 0, Math.PI * 2);
        context.fillStyle = "#00D9C0";
        context.fill();
    });

    // Draw time labels for first and latest measurements.
    context.fillStyle = "#8993A5";
    context.font = "10px Inter, sans-serif";

    const firstTime = validRecords[0].timestamp;
    const lastTime = validRecords[validRecords.length - 1].timestamp;

    context.textAlign = "left";
    context.fillText(
        firstTime ? formatTime(firstTime) : "",
        left,
        height - 8
    );

    context.textAlign = "right";
    context.fillText(
        lastTime ? formatTime(lastTime) : "",
        width - right,
        height - 8
    );

    if (note) {
        const latest = points[points.length - 1].value;

        note.textContent =
            `${validRecords.length} measurements | Latest entropy: ${latest.toFixed(2)} / 8`;
    }
}

// Dashboard refresh


async function refreshDashboard() {
    try {
        const results = await Promise.all([
            fetchAPI(API.health),
            fetchAPI(API.status),
            fetchAPI(API.alerts),
            fetchAPI(API.events),
            fetchAPI(API.processes),
            fetchAPI(API.topFiles),
            fetchAPI(API.entropy)
        ]);

        const [
            health,
            status,
            alerts,
            events,
            processes,
            topFiles,
            entropyData
        ] = results;

        if (health.status !== "healthy") {
            throw new Error("RDRS health check failed.");
        }

        updateConnectionStatus(true);

        renderThreatStatus(status);
        renderAlerts(alerts);
        renderEvents(events);

        renderCPUChart(processes);
        renderTopFiles(topFiles);
        renderEntropyChart(entropyData);

        setText("last-updated", new Date().toLocaleTimeString());

        console.log("RDRS dashboard refreshed successfully.");

    } catch (error) {
        updateConnectionStatus(false);

        console.error("Dashboard refresh failed:", error);

        setText("last-updated", "Connection error");
    }
}


// Navigation

function setupNavigation() {
    const links = document.querySelectorAll(".nav-link");

    links.forEach(link => {
        link.addEventListener("click", () => {
            links.forEach(item => item.classList.remove("active"));
            link.classList.add("active");
        });
    });
}

// Initialize dashboard

document.addEventListener("DOMContentLoaded", () => {
    setupNavigation();

    refreshDashboard();

    setInterval(
        refreshDashboard,
        REFRESH_INTERVAL
    );

    console.log("RDRS dashboard initialized.");
});
