"use strict";

/* ==========================================================
   SENTINEL FIREWALL
   LOGS PAGE
   ========================================================== */

let logsData = {
    statistics: {},
    entries: []
};

const REFRESH_INTERVAL = 2000;

let refreshTimer = null;
let isFetching = false;


/* ==========================================================
   HTML ESCAPE
   Prevents log messages from injecting HTML/JS.
   ========================================================== */

function escapeHtml(value) {

    return String(value ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");

}


/* ==========================================================
   SET TEXT
   ========================================================== */

function setText(id, value) {

    const element = document.getElementById(id);

    if (!element) {
        return;
    }

    element.textContent = value ?? 0;

}


/* ==========================================================
   TOAST
   ========================================================== */

let toastTimer = null;

function showToast(message, type = "success") {

    const toast = document.getElementById("logsToast");

    if (!toast) {
        return;
    }

    toast.textContent = message;

    toast.className =
        "logs-toast show " + type;

    clearTimeout(toastTimer);

    toastTimer = setTimeout(() => {

        toast.classList.remove("show");

    }, 3000);

}


/* ==========================================================
   FETCH LOGS
   ========================================================== */

async function fetchLogs(showMessage = false) {

    if (isFetching) {
        return;
    }

    isFetching = true;

    const refreshButtons = [
        document.getElementById("refreshLogs")
    ];

    refreshButtons.forEach(button => {

        if (button) {
            button.disabled = true;
        }

    });


    try {

        const response = await fetch(
            "/api/logs",
            {
                method: "GET",
                cache: "no-store",
                headers: {
                    "Accept": "application/json"
                }
            }
        );


        if (!response.ok) {

            if (response.status === 401) {

                window.location.href =
                    "/login?next=/logs";

                return;

            }

            throw new Error(
                `HTTP ${response.status}`
            );

        }


        const data = await response.json();


        if (!data || typeof data !== "object") {

            throw new Error(
                "Invalid response from server."
            );

        }


        logsData = {

            statistics:
                data.statistics || {},

            entries:
                Array.isArray(data.entries)
                    ? data.entries
                    : []

        };


        updateLogsPage();


        if (showMessage) {

            showToast(
                "Logs refreshed successfully.",
                "success"
            );

        }

    }
    catch (error) {

        console.error(
            "Sentinel Logs Error:",
            error
        );


        showToast(
            "Unable to load system logs.",
            "error"
        );

        renderErrorState();

    }
    finally {

        isFetching = false;

        refreshButtons.forEach(button => {

            if (button) {
                button.disabled = false;
            }

        });

    }

}


/* ==========================================================
   UPDATE PAGE
   ========================================================== */

function updateLogsPage() {

    updateStatistics();

    updateTable();

    updateAlerts();

    updateLastUpdated();

}


/* ==========================================================
   UPDATE STATISTICS
   ========================================================== */

function updateStatistics() {

    const stats =
        logsData.statistics || {};


    setText(
        "infoCount",
        Number(stats.info || 0)
    );


    setText(
        "networkCount",
        Number(stats.network || 0)
    );


    setText(
        "firewallCount",
        Number(stats.firewall || 0)
    );


    setText(
        "deviceCount",
        Number(stats.device || 0)
    );


    setText(
        "errorCount",
        Number(stats.error || 0)
    );


    setText(
        "totalLogs",
        Number(stats.total || 0)
    );


    setText(
        "securityFirewall",
        Number(stats.firewall || 0)
    );


    setText(
        "securityNetwork",
        Number(stats.network || 0)
    );


    setText(
        "securityDevice",
        Number(stats.device || 0)
    );


    setText(
        "securityErrors",
        Number(stats.error || 0)
    );

}


/* ==========================================================
   LAST UPDATED
   ========================================================== */

function updateLastUpdated() {

    const now =
        new Date().toLocaleTimeString();


    setText(
        "lastUpdated",
        "Last Updated: " + now
    );

}


/* ==========================================================
   PARSE LOG
   ========================================================== */

function parseLog(log) {

    const text =
        String(log ?? "");


    const match = text.match(
        /^\[(.*?)\]\s+\[(.*?)\]\s+(.*)$/
    );


    if (!match) {

        return {

            timestamp: "--",

            type: "INFO",

            message: text

        };

    }


    return {

        timestamp: match[1],

        type: match[2].toUpperCase(),

        message: match[3]

    };

}


/* ==========================================================
   UPDATE TABLE
   ========================================================== */

function updateTable() {

    const table =
        document.getElementById("logsTable");


    if (!table) {
        return;
    }


    const entries =
        Array.isArray(logsData.entries)
            ? logsData.entries
            : [];


    const searchElement =
        document.getElementById("searchLogs");


    const filterElement =
        document.getElementById("logFilter");


    const searchText =
        String(
            searchElement?.value || ""
        )
        .trim()
        .toLowerCase();


    const filterValue =
        filterElement?.value || "ALL";


    const filteredLogs = [];


    entries.forEach(log => {

        const parsed =
            parseLog(log);


        const completeText =
            String(log)
                .toLowerCase();


        if (
            searchText &&
            !completeText.includes(searchText)
        ) {

            return;

        }


        if (
            filterValue !== "ALL" &&
            parsed.type !== filterValue
        ) {

            return;

        }


        filteredLogs.push(parsed);

    });


    if (filteredLogs.length === 0) {

        table.innerHTML = `

            <tr>

                <td
                    colspan="3"
                    class="logs-empty">

                    <i
                        class="fa-solid fa-file-circle-xmark"
                        style="
                            display:block;
                            font-size:22px;
                            margin-bottom:9px;
                            color:#5f7698;
                        ">
                    </i>

                    No matching logs found.

                </td>

            </tr>

        `;

        return;

    }


    let html = "";


    filteredLogs
        .slice()
        .reverse()
        .forEach(log => {

            const safeType =
                escapeHtml(
                    log.type
                );


            const safeTimestamp =
                escapeHtml(
                    log.timestamp
                );


            const safeMessage =
                escapeHtml(
                    log.message
                );


            const badgeClass =
                log.type
                    .toLowerCase()
                    .replace(
                        /[^a-z]/g,
                        ""
                    );


            html += `

                <tr>

                    <td class="logs-timestamp">

                        ${safeTimestamp}

                    </td>


                    <td>

                        <span
                            class="log-badge ${badgeClass}">

                            ${safeType}

                        </span>

                    </td>


                    <td class="logs-message">

                        ${safeMessage}

                    </td>

                </tr>

            `;

        });


    table.innerHTML = html;

}


/* ==========================================================
   RECENT ALERTS
   ========================================================== */

function updateAlerts() {

    const container =
        document.getElementById(
            "alertsContainer"
        );


    if (!container) {
        return;
    }


    const entries =
        Array.isArray(logsData.entries)
            ? logsData.entries
            : [];


    const alerts =
        entries
            .map(parseLog)
            .filter(log => {

                return [
                    "ERROR",
                    "WARNING",
                    "FIREWALL"
                ].includes(log.type);

            });


    if (alerts.length === 0) {

        container.innerHTML = `

            <div class="logs-alert">

                <div class="logs-alert-icon">

                    <i class="fa-solid fa-shield-check"></i>

                </div>

                <div class="logs-alert-content">

                    <div class="logs-alert-type">
                        SECURITY STATUS
                    </div>

                    <div class="logs-alert-message">

                        No recent security alerts detected.

                    </div>

                </div>

            </div>

        `;

        return;

    }


    let html = "";


    alerts
        .slice(-5)
        .reverse()
        .forEach(alert => {

            let alertClass = "";

            let icon =
                "fa-triangle-exclamation";


            if (alert.type === "WARNING") {

                alertClass = "warning";

                icon =
                    "fa-triangle-exclamation";

            }
            else if (alert.type === "FIREWALL") {

                alertClass = "firewall";

                icon =
                    "fa-shield-halved";

            }
            else if (alert.type === "ERROR") {

                alertClass = "";

                icon =
                    "fa-circle-xmark";

            }


            html += `

                <div
                    class="logs-alert ${alertClass}">

                    <div class="logs-alert-icon">

                        <i
                            class="fa-solid ${icon}">
                        </i>

                    </div>


                    <div class="logs-alert-content">

                        <div class="logs-alert-type">

                            ${escapeHtml(alert.type)}

                        </div>


                        <div class="logs-alert-message">

                            ${escapeHtml(alert.message)}

                        </div>

                    </div>

                </div>

            `;

        });


    container.innerHTML = html;

}


/* ==========================================================
   ERROR STATE
   ========================================================== */

function renderErrorState() {

    const table =
        document.getElementById(
            "logsTable"
        );


    if (!table) {
        return;
    }


    table.innerHTML = `

        <tr>

            <td
                colspan="3"
                class="logs-empty">

                <i
                    class="fa-solid fa-circle-exclamation"
                    style="
                        display:block;
                        font-size:22px;
                        margin-bottom:9px;
                        color:#f87171;
                    ">
                </i>

                Unable to load logs.

            </td>

        </tr>

    `;

}


/* ==========================================================
   EXPORT LOGS
   ========================================================== */

function downloadLogs() {

    const entries =
        Array.isArray(logsData.entries)
            ? logsData.entries
            : [];


    if (entries.length === 0) {

        showToast(
            "There are no logs to export.",
            "error"
        );

        return;

    }


    const content =
        entries.join("\n") + "\n";


    const blob =
        new Blob(
            [content],
            {
                type:
                    "text/plain;charset=utf-8"
            }
        );


    const url =
        URL.createObjectURL(blob);


    const link =
        document.createElement("a");


    link.href = url;

    link.download =
        "sentinel-firewall-logs.txt";


    document.body.appendChild(link);

    link.click();

    link.remove();


    URL.revokeObjectURL(url);


    showToast(
        "Logs exported successfully.",
        "success"
    );

}


/* ==========================================================
   CLEAR LOGS
   ========================================================== */

async function clearLogs() {

    const entries =
        Array.isArray(logsData.entries)
            ? logsData.entries
            : [];


    if (entries.length === 0) {

        showToast(
            "There are no logs to clear.",
            "error"
        );

        return;

    }


    const confirmed =
        window.confirm(
            "Are you sure you want to permanently clear all Sentinel Firewall logs?"
        );


    if (!confirmed) {
        return;
    }


    const button =
        document.getElementById(
            "clearLogs"
        );


    if (button) {
        button.disabled = true;
    }


    try {

        const response =
            await fetch(
                "/api/logs/clear",
                {
                    method: "POST",

                    headers: {
                        "Accept":
                            "application/json"
                    }
                }
            );


        if (!response.ok) {

            if (response.status === 401) {

                window.location.href =
                    "/login?next=/logs";

                return;

            }

            throw new Error(
                `HTTP ${response.status}`
            );

        }


        const data =
            await response.json();


        if (!data.success) {

            throw new Error(
                data.message ||
                "Unable to clear logs."
            );

        }


        logsData = {

            statistics: {
                total: 0,
                info: 0,
                warning: 0,
                error: 0,
                firewall: 0,
                network: 0,
                device: 0
            },

            entries: []

        };


        updateLogsPage();


        showToast(
            "All logs were cleared successfully.",
            "success"
        );

    }
    catch (error) {

        console.error(
            "Clear Logs Error:",
            error
        );


        showToast(
            error.message ||
            "Unable to clear logs.",
            "error"
        );

    }
    finally {

        if (button) {
            button.disabled = false;
        }

    }

}


/* ==========================================================
   EVENT LISTENERS
   ========================================================== */

document.addEventListener(
    "DOMContentLoaded",
    () => {

        fetchLogs();


        refreshTimer =
            setInterval(
                () => fetchLogs(false),
                REFRESH_INTERVAL
            );


        const refreshButton =
            document.getElementById(
                "refreshLogs"
            );


        const exportButton =
            document.getElementById(
                "downloadLogs"
            );


        const clearButton =
            document.getElementById(
                "clearLogs"
            );


        const searchInput =
            document.getElementById(
                "searchLogs"
            );


        const filterSelect =
            document.getElementById(
                "logFilter"
            );


        refreshButton?.addEventListener(
            "click",
            () => fetchLogs(true)
        );


        exportButton?.addEventListener(
            "click",
            downloadLogs
        );


        clearButton?.addEventListener(
            "click",
            clearLogs
        );


        searchInput?.addEventListener(
            "input",
            updateTable
        );


        filterSelect?.addEventListener(
            "change",
            updateTable
        );

    }
);