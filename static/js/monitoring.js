"use strict";

/*
==========================================================
 SENTINEL FIREWALL - SOC MONITORING
==========================================================
*/

const SOC_REFRESH = 1000;

let lastTraffic = [];
let lastDevices = [];


/* ==========================================================
   HELPERS
========================================================== */

function valueOf(value, fallback = "") {
    return value === null || value === undefined ? fallback : value;
}

function escapeHtml(value) {
    return String(valueOf(value, ""))
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

function numberValue(value, fallback = 0) {
    const n = Number(value);
    return Number.isFinite(n) ? n : fallback;
}

function formatNumber(value) {
    return numberValue(value).toLocaleString();
}

function formatBytes(value) {
    const bytes = numberValue(value);

    if (bytes <= 0) return "0 B";
    if (bytes < 1024) return `${bytes.toFixed(0)} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
    if (bytes < 1024 * 1024 * 1024) {
        return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
    }

    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function percentValue(value) {
    if (value && typeof value === "object") {
        return numberValue(
            value.percent ??
            value.percentage ??
            value.usage,
            0
        );
    }

    return numberValue(value, 0);
}

async function fetchJson(url) {
    try {
        const response = await fetch(url, { cache: "no-store" });

        if (!response.ok) {
            throw new Error(`${url} returned HTTP ${response.status}`);
        }

        return await response.json();
    } catch (error) {
        console.error(`[Sentinel] API error: ${url}`, error);
        return null;
    }
}


/* ==========================================================
   TRAFFIC NORMALIZATION
========================================================== */

function normalizeTraffic(raw) {
    if (!raw) return [];

    if (Array.isArray(raw)) {
        return raw
            .map(normalizeTrafficItem)
            .filter(Boolean);
    }

    if (typeof raw === "object") {
        return Object.entries(raw)
            .map(([ip, item]) => {
                if (item && typeof item === "object") {
                    return normalizeTrafficItem({ ip, ...item });
                }

                return normalizeTrafficItem({ ip, packets: item });
            })
            .filter(Boolean);
    }

    return [];
}

function normalizeTrafficItem(item) {
    if (!item || typeof item !== "object") return null;

    return {
        ip: String(
            item.ip ??
            item.remote_ip ??
            item.destination_ip ??
            item.dst_ip ??
            item.source_ip ??
            "Unknown"
        ),
        domain: String(
            item.domain ??
            item.hostname ??
            item.host ??
            item.dns ??
            "Unknown / No DNS"
        ),
        protocol: String(
            item.protocol ??
            item.proto ??
            "IP"
        ),
        port: item.port ?? item.destination_port ?? item.dst_port ?? 0,
        packets: numberValue(
            item.packets ?? item.packet_count ?? item.count,
            0
        ),
        bytes: numberValue(
            item.bytes ?? item.byte_count ?? item.total_bytes,
            0
        ),
        direction: String(
            item.direction ?? item.dir ?? "OUT"
        )
    };
}

function directionHtml(direction) {
    const value = String(direction || "OUT").toUpperCase();

    if (value === "IN") {
        return `<span class="soc-direction-in">↓ IN</span>`;
    }

    return `<span class="soc-direction-out">↑ OUT</span>`;
}


/* ==========================================================
   SYSTEM
========================================================== */

async function loadSocSystem() {
    const data = await fetchJson("/api/system");
    if (!data) return;

    const cpu = percentValue(data.cpu);
    const ram = percentValue(data.ram);
    const disk = percentValue(data.disk);

    const cpuElement = document.getElementById("socCpu");
    const ramElement = document.getElementById("socRam");
    const diskElement = document.getElementById("socDisk");
    const internetElement = document.getElementById("socInternet");
    const updateElement = document.getElementById("socLastUpdate");

    if (cpuElement) cpuElement.textContent = `${cpu.toFixed(1)}%`;
    if (ramElement) ramElement.textContent = `${ram.toFixed(1)}%`;
    if (diskElement) diskElement.textContent = `${disk.toFixed(1)}%`;
    if (internetElement) {
        internetElement.textContent = String(
            data.internet ?? "Unknown"
        );
    }
    if (updateElement) {
        updateElement.textContent = new Date().toLocaleTimeString();
    }
}


/* ==========================================================
   MONITORING SUMMARY
========================================================== */

async function loadSocMonitoring() {
    const response = await fetchJson("/api/monitoring");
    if (!response) return;

    const data = response.data || response;

    updateSecurityActivity(
        response.security
    );

    const packets = numberValue(
        data.packet_count ?? response.packet_count,
        0
    );

    const traffic = normalizeTraffic(
        data.top_traffic || []
    );

    const packetElement = document.getElementById("socPackets");
    const flowElement = document.getElementById("socFlows");

    if (packetElement) {
        packetElement.textContent = formatNumber(packets);
    }

    if (flowElement) {
        flowElement.textContent = formatNumber(traffic.length);
    }

    if (traffic.length) {
        lastTraffic = traffic;
        renderTraffic(traffic);
    }
}


/* ==========================================================
   DEDICATED TRAFFIC
========================================================== */

async function loadSocTraffic() {
    const response = await fetchJson("/api/traffic");
    if (!response) return;

    const traffic = normalizeTraffic(
        response.top_traffic || []
    );

    const packets = numberValue(
        response.packet_count,
        0
    );

    const packetElement = document.getElementById("socPackets");
    const flowElement = document.getElementById("socFlows");

    if (packetElement) {
        packetElement.textContent = formatNumber(packets);
    }

    if (flowElement) {
        flowElement.textContent = formatNumber(traffic.length);
    }

    if (traffic.length) {
        lastTraffic = traffic;
        renderTraffic(traffic);
    }
}


/* ==========================================================
   DEVICE DATA
========================================================== */

async function loadSocDevices() {
    const response = await fetchJson("/api/device-traffic");

    if (!response) {
        renderDeviceEmpty("Unable to reach device telemetry.");
        return;
    }

    let devices = response.devices || [];

    if (!Array.isArray(devices) && devices && typeof devices === "object") {
        devices = Object.entries(devices).map(([ip, item]) => {
            if (item && typeof item === "object") {
                return { ip, ...item };
            }
            return { ip, packets: item };
        });
    }

    if (!Array.isArray(devices)) {
        devices = [];
    }

    lastDevices = devices;

    const deviceMetric = document.getElementById("socDevices");
    const deviceBadge = document.getElementById("deviceCountBadge");

    if (deviceMetric) {
        deviceMetric.textContent = formatNumber(devices.length);
    }

    if (deviceBadge) {
        deviceBadge.textContent = `${devices.length} ${devices.length === 1 ? "device" : "devices"}`;
    }

    renderDevices(devices);
    updatePiTelemetry(devices);
}

function findRaspberryPi(devices) {
    return devices.find(device => {
        const hostname = String(
            device.hostname ||
            device.name ||
            ""
        ).toLowerCase();

        return (
            hostname.includes("sentinel-pi") ||
            hostname.includes("raspberry") ||
            hostname.includes("raspberrypi") ||
            hostname === "pi"
        );
    }) || null;
}

function updatePiTelemetry(devices) {
    const pi = findRaspberryPi(devices);
    const piAddress = document.getElementById("piAddress");
    const piClientCount = document.getElementById("piClientCount");

    if (piAddress) {
        piAddress.textContent = pi
            ? String(pi.ip || "Detected")
            : "Not detected";
    }

    const downstream = devices.filter(device => device !== pi);

    if (piClientCount) {
        if (!pi) {
            piClientCount.textContent = "Waiting for Pi telemetry";
        } else if (downstream.length > 0) {
            piClientCount.textContent =
                `${downstream.length} client${downstream.length === 1 ? "" : "s"} visible`;
        } else {
            piClientCount.textContent = "Pi connected — waiting for client telemetry";
        }
    }
}

function renderDeviceEmpty(message) {
    const container = document.getElementById("socDevicesGrid");
    if (!container) return;

    container.innerHTML = `
        <div class="soc-empty">
            <i class="fa-solid fa-satellite-dish"></i>
            <strong>Waiting for device telemetry</strong>
            <span>${escapeHtml(message)}</span>
        </div>
    `;
}

function renderDevices(devices) {
    const container = document.getElementById("socDevicesGrid");
    if (!container) return;

    if (!devices.length) {
        renderDeviceEmpty("No connected LAN devices detected yet.");
        return;
    }

    container.innerHTML = devices.map(device => {
        const hostname = String(
            device.hostname ||
            device.name ||
            "Unknown Device"
        );

        const ip = String(
            device.ip ||
            device.ip_address ||
            "Unknown IP"
        );

        const mac = String(
            device.mac ||
            device.mac_address ||
            ""
        );

        const packets = numberValue(
            device.packets ?? device.packet_count,
            0
        );

        const bytes = numberValue(
            device.bytes ?? device.byte_count,
            0
        );

        return `
            <div class="soc-device-card">

                <div class="soc-device-top">
                    <div class="soc-device-icon">
                        <i class="fa-solid fa-desktop"></i>
                    </div>

                    <div class="soc-device-heading">
                        <div class="soc-device-name">
                            ${escapeHtml(hostname)}
                        </div>
                        <div class="soc-device-ip">
                            ${escapeHtml(ip)}
                            ${mac ? ` · ${escapeHtml(mac)}` : ""}
                        </div>
                    </div>

                </div>

                <div class="soc-device-stats">
                    <div class="soc-device-stat">
                        <span>PACKETS</span>
                        <strong>${formatNumber(packets)}</strong>
                    </div>

                    <div class="soc-device-stat">
                        <span>BYTES</span>
                        <strong>${formatBytes(bytes)}</strong>
                    </div>
                </div>

            </div>
        `;
    }).join("");

}


/* ==========================================================
   GLOBAL TRAFFIC TABLE
========================================================== */

function renderTraffic(traffic) {
    const tbody = document.getElementById("socTrafficBody");
    if (!tbody) return;

    if (!traffic.length) {
        tbody.innerHTML = `
            <tr>
                <td colspan="8" class="soc-table-empty">
                    Waiting for packet data...
                </td>
            </tr>
        `;
        return;
    }

    const rankedTraffic = [...traffic]
        .sort((a, b) => b.packets - a.packets)
        .slice(0, 12);

    tbody.innerHTML = rankedTraffic.map((item, index) => {
        const domain = item.domain === "Unknown / No DNS"
            ? "IP-only / no DNS name"
            : item.domain;

        return `
            <tr>
                <td>
                    <strong>#${index + 1}</strong>
                </td>

                <td>
                    ${escapeHtml(domain)}
                </td>

                <td>
                    <code>${escapeHtml(item.ip)}</code>
                </td>

                <td>
                    ${escapeHtml(item.protocol)}
                </td>

                <td>
                    ${escapeHtml(item.port)}
                </td>

                <td>
                    <strong>${formatNumber(item.packets)}</strong>
                </td>

                <td>
                    ${formatBytes(item.bytes)}
                </td>

                <td>
                    ${directionHtml(item.direction)}
                </td>
            </tr>
        `;
    }).join("");
}


/* ==========================================================
   SECURITY STATUS
========================================================== */

function updateSecurityStatus() {
    const threats = document.getElementById("socThreats");
    const threatSub = document.getElementById("socThreatSub");
    const securityMessage = document.getElementById("securityMessage");

    if (threats) threats.textContent = "SECURE";
    if (threatSub) threatSub.textContent = "No active alerts";
    if (securityMessage) securityMessage.textContent = "No active security alerts";
}


/* ==========================================================
   REFRESH
========================================================== */

async function refreshSoc() {

    await Promise.allSettled([
        loadSocSystem(),
        loadSocMonitoring(),
        loadSocTraffic(),
        loadSocDevices()
    ]);

}


/* ==========================================================
   START
========================================================== */

document.addEventListener("DOMContentLoaded", () => {
    console.log("[Sentinel] SOC monitoring started.");

    refreshSoc();
    setInterval(refreshSoc, SOC_REFRESH);

});

/* ==========================================
   Security Activity
========================================== */

function updateSecurityActivity(security) {

    if (!security) {
        return;
    }

    const summary = security.summary || {};

    const status = summary.status || "NORMAL";

    const activeEvents =
        summary.active_events || 0;

    const events =
        security.events || [];


    /* ------------------------------------------
       Security status
    ------------------------------------------ */

    const statusElement =
        document.getElementById(
            "securityStatus"
        );

    const securityIcon =
        document.querySelector(
            ".soc-security-icon i"
        );

    if (statusElement) {

        if (status === "THREAT") {

            statusElement.textContent =
                "THREAT";

            statusElement.classList.remove(
                "normal"
            );

            statusElement.classList.add(
                "threat"
            );
            if (securityIcon) {
                securityIcon.className =
                    "fa-solid fa-triangle-exclamation";
            }

        } else {

            statusElement.textContent =
                "NORMAL";

            statusElement.classList.remove(
                "threat"
            );

            statusElement.classList.add(
                "normal"
            );

            if (securityIcon) {
                securityIcon.className =
                    "fa-solid fa-check";
            }
        }
    }


    /* ------------------------------------------
       Security message
    ------------------------------------------ */

    const messageElement =
        document.getElementById(
            "securityMessage"
        );

    const detailsElement =
        document.getElementById(
            "securityDetails"
        );


    if (
        activeEvents > 0
        &&
        events.length > 0
    ) {

        const latest =
            events[0];

        if (messageElement) {

            messageElement.textContent =
                `${latest.type.replaceAll("_", " ")} detected`;
        }


        if (detailsElement) {

            detailsElement.textContent =
                `Source: ${latest.source_ip || "-"}` +
                ` • Action: ${latest.action || "-"}`;
        }

    } else {

        if (messageElement) {

            messageElement.textContent =
                "No active security alerts";
        }


        if (detailsElement) {

            detailsElement.textContent =
                "Local threat detection will appear here.";
        }
    }
}