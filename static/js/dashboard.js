"use strict";

/* ==========================================================
   SENTINEL FIREWALL
   DASHBOARD CONTROLLER
========================================================== */

const DASHBOARD_REFRESH = 2000;

let dashboardTimer = null;
let dashboardLoading = false;


/* ==========================================================
   HELPERS
========================================================== */

function getElement(id) {

    return document.getElementById(id);

}


function setText(id, value) {

    const element = getElement(id);

    if (element) {

        element.textContent =
            value === undefined ||
            value === null ||
            value === ""
                ? "--"
                : value;

    }

}


function firstValue(object, keys, fallback = 0) {

    if (!object || typeof object !== "object") {

        return fallback;

    }

    for (const key of keys) {

        if (
            object[key] !== undefined &&
            object[key] !== null
        ) {

            return object[key];

        }

    }

    return fallback;

}


function numberValue(value) {

    const number = Number(value);

    return Number.isFinite(number)
        ? number
        : 0;

}


function formatNumber(value) {

    return numberValue(value).toLocaleString();

}


function formatPercent(value) {

    return (
        numberValue(value).toFixed(1)
        + "%"
    );

}


function formatBytes(bytes) {

    bytes = numberValue(bytes);

    if (bytes < 1024) {

        return bytes.toFixed(0) + " B";

    }

    if (bytes < 1024 * 1024) {

        return (
            (bytes / 1024).toFixed(1)
            + " KB"
        );

    }

    if (bytes < 1024 * 1024 * 1024) {

        return (
            (bytes / (1024 * 1024)).toFixed(1)
            + " MB"
        );

    }

    if (
        bytes <
        1024 * 1024 * 1024 * 1024
    ) {

        return (
            (
                bytes /
                (1024 * 1024 * 1024)
            ).toFixed(2)
            + " GB"
        );

    }

    return (
        (
            bytes /
            (1024 * 1024 * 1024 * 1024)
        ).toFixed(2)
        + " TB"
    );

}


/* ==========================================================
   FIXED NETWORK RATE FORMATTER

   backend/network.py returns:

       upload_speed
       download_speed

   in KB/s.

   Therefore these values MUST NOT be treated as bytes/s.
========================================================== */

function formatRate(value) {

    value = numberValue(value);

    if (value < 0) {

        value = 0;

    }

    if (value < 1024) {

        return value.toFixed(2) + " KB/s";

    }

    if (value < 1024 * 1024) {

        return (
            (value / 1024).toFixed(2)
            + " MB/s"
        );

    }

    return (
        (value / (1024 * 1024)).toFixed(2)
        + " GB/s"
    );

}


function formatUptime(seconds) {

    seconds = numberValue(seconds);

    if (!seconds) {

        return "Unknown";

    }

    const days =
        Math.floor(seconds / 86400);

    const hours =
        Math.floor(
            (seconds % 86400) / 3600
        );

    const minutes =
        Math.floor(
            (seconds % 3600) / 60
        );

    if (days > 0) {

        return (
            days +
            "d " +
            hours +
            "h " +
            minutes +
            "m"
        );

    }

    if (hours > 0) {

        return (
            hours +
            "h " +
            minutes +
            "m"
        );

    }

    return minutes + "m";

}


function escapeHtml(value) {

    return String(value ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");

}


/* ==========================================================
   API
========================================================== */

async function dashboardRequest(url) {

    const response =
        await fetch(
            url,
            {
                method: "GET",
                cache: "no-store",
                credentials: "same-origin"
            }
        );

    if (!response.ok) {

        throw new Error(
            "Dashboard API returned HTTP " +
            response.status
        );

    }

    return await response.json();

}


/* ==========================================================
   SYSTEM
========================================================== */

function updateSystem(system) {

    system = system || {};

    const cpu =
        firstValue(
            system,
            [
                "cpu",
                "cpu_percent",
                "cpu_usage"
            ],
            0
        );

    const ram =
        firstValue(
            system,
            [
                "ram",
                "ram_percent",
                "memory_percent",
                "memory_usage"
            ],
            0
        );

    const disk =
        firstValue(
            system,
            [
                "disk",
                "disk_percent",
                "disk_usage"
            ],
            0
        );

    const hostname =
        firstValue(
            system,
            [
                "hostname",
                "host_name"
            ],
            "Unknown"
        );

    const osName =
        firstValue(
            system,
            [
                "os",
                "os_name",
                "operating_system",
                "platform"
            ],
            "Unknown"
        );

    const uptime =
        firstValue(
            system,
            [
                "uptime",
                "uptime_seconds"
            ],
            0
        );


    setText(
        "dashboardCpu",
        formatPercent(cpu)
    );


    setText(
        "dashboardCpuSub",
        "System processor"
    );


    setText(
        "dashboardRam",
        formatPercent(ram)
    );


    setText(
        "healthHostname",
        hostname
    );


    setText(
        "healthOS",
        osName
    );


    setText(
        "healthDisk",
        formatPercent(disk)
    );


    setText(
        "healthUptime",
        formatUptime(uptime)
    );

}


/* ==========================================================
   NETWORK
========================================================== */

function updateNetwork(network) {

    network = network || {};

    /*
       /api/dashboard returns:

       network: {
           statistics: {
               upload_speed,
               download_speed,
               bytes_sent,
               bytes_received,
               packets_sent,
               packets_received
           },
           interfaces: [...]
       }

       The previous dashboard code was reading the
       statistics directly from "network", which caused
       Download and Upload to remain 0.
    */

    const stats =
        network.statistics || network;


    const received =
        firstValue(
            stats,
            [
                "bytes_recv",
                "bytes_received",
                "received_bytes",
                "rx_bytes"
            ],
            0
        );


    const sent =
        firstValue(
            stats,
            [
                "bytes_sent",
                "bytes_transmitted",
                "sent_bytes",
                "tx_bytes"
            ],
            0
        );


    const packetsReceived =
        firstValue(
            stats,
            [
                "packets_recv",
                "packets_received",
                "rx_packets"
            ],
            0
        );


    const packetsSent =
        firstValue(
            stats,
            [
                "packets_sent",
                "packets_transmitted",
                "tx_packets"
            ],
            0
        );


    /*
       IMPORTANT:
       backend/network.py returns these values in KB/s.
    */

    const downloadRate =
        numberValue(
            firstValue(
                stats,
                [
                    "download_speed",
                    "download_rate",
                    "rx_speed",
                    "receive_speed"
                ],
                0
            )
        );


    const uploadRate =
        numberValue(
            firstValue(
                stats,
                [
                    "upload_speed",
                    "upload_rate",
                    "tx_speed",
                    "send_speed"
                ],
                0
            )
        );


    /*
       Dashboard Download
    */

    setText(
        "dashboardDownload",
        formatRate(downloadRate)
    );


    setText(
        "dashboardDownloadRate",
        formatRate(downloadRate)
    );


    /*
       Dashboard Upload
    */

    setText(
        "dashboardUploadRate",
        formatRate(uploadRate)
    );


    /*
       Total traffic
    */

    setText(
        "totalReceived",
        formatBytes(received)
    );


    setText(
        "totalSent",
        formatBytes(sent)
    );


    /*
       Packet counters
    */

    setText(
        "packetsReceived",
        formatNumber(packetsReceived)
    );


    setText(
        "packetsSent",
        formatNumber(packetsSent)
    );


    /*
       Traffic bars
    */

    const maxRate =
        Math.max(
            downloadRate,
            uploadRate,
            1
        );


    const downloadPercent =
        downloadRate > 0
            ? Math.min(
                100,
                Math.max(
                    8,
                    (downloadRate / maxRate) * 100
                )
            )
            : 0;


    const uploadPercent =
        uploadRate > 0
            ? Math.min(
                100,
                Math.max(
                    8,
                    (uploadRate / maxRate) * 100
                )
            )
            : 0;


    const downloadBar =
        getElement("downloadBar");


    if (downloadBar) {

        downloadBar.style.width =
            downloadPercent + "%";

    }


    const uploadBar =
        getElement("uploadBar");


    if (uploadBar) {

        uploadBar.style.width =
            uploadPercent + "%";

    }


    /*
       Network interfaces are NOT inside statistics.
    */

    updateInterfaces(
        firstValue(
            network,
            [
                "interfaces",
                "network_interfaces"
            ],
            []
        )
    );

}

/* ==========================================================
   INTERFACES
========================================================== */

function updateInterfaces(interfaces) {

    const grid =
        getElement("interfaceGrid");

    const count =
        getElement("interfaceCount");


    if (!Array.isArray(interfaces)) {

        interfaces = [];

    }


    if (count) {

        count.textContent =
            interfaces.length;

    }


    if (!grid) {

        return;

    }


    if (!interfaces.length) {

        grid.innerHTML = `
            <div class="sd-empty">
                No interface information available
            </div>
        `;

        return;

    }


    grid.innerHTML =
        interfaces
            .slice(0, 6)
            .map(
                (item) => {

                    const name =
                        firstValue(
                            item,
                            [
                                "name",
                                "interface",
                                "device"
                            ],
                            "Interface"
                        );


                    const address =
                        firstValue(
                            item,
                            [
                                "ip",
                                "address",
                                "ipv4"
                            ],
                            "No IP"
                        );


                    const state =
                        firstValue(
                            item,
                            [
                                "state",
                                "status"
                            ],
                            "UP"
                        );


                    return `

                        <div class="sd-interface">

                            <div class="sd-interface-name">

                                <i class="fa-solid fa-network-wired"></i>

                                ${escapeHtml(name)}

                            </div>

                            <div class="sd-interface-address">

                                ${escapeHtml(address)}

                            </div>

                            <div class="sd-interface-status">

                                ${escapeHtml(
                                    String(state).toUpperCase()
                                )}

                            </div>

                        </div>

                    `;

                }
            )
            .join("");

}


/* ==========================================================
   FIREWALL
========================================================== */

function updateFirewall(firewall) {

    firewall = firewall || {};


    const running =
        Boolean(
            firstValue(
                firewall,
                [
                    "running",
                    "enabled"
                ],
                false
            )
        );


    const blockedIPs =
        numberValue(
            firstValue(
                firewall,
                [
                    "blocked_ip_count"
                ],
                Array.isArray(
                    firewall.blocked_ips
                )
                    ? firewall.blocked_ips.length
                    : 0
            )
        );


    const blockedPorts =
        numberValue(
            firstValue(
                firewall,
                [
                    "blocked_port_count"
                ],
                Array.isArray(
                    firewall.blocked_ports
                )
                    ? firewall.blocked_ports.length
                    : 0
            )
        );


    const blockedDomains =
        numberValue(
            firstValue(
                firewall,
                [
                    "blocked_domain_count"
                ],
                Array.isArray(
                    firewall.blocked_domains
                )
                    ? firewall.blocked_domains.length
                    : 0
            )
        );


    const rules =
        numberValue(
            firstValue(
                firewall,
                [
                    "rule_count",
                    "sentinel_rule_count"
                ],
                0
            )
        );


    setText(
        "dashboardBlocked",
        formatNumber(blockedIPs)
    );


    setText(
        "securityBlockedIPs",
        formatNumber(blockedIPs)
    );


    setText(
        "securityBlockedPorts",
        formatNumber(blockedPorts)
    );


    setText(
        "securityBlockedDomains",
        formatNumber(blockedDomains)
    );


    setText(
        "securityRules",
        formatNumber(rules)
    );


    const firewallText =
        getElement(
            "dashboardFirewallText"
        );


    const badge =
        getElement(
            "securityBadge"
        );


    const message =
        getElement(
            "securityMessage"
        );


    if (running) {

        if (firewallText) {

            firewallText.textContent =
                "FIREWALL ACTIVE";

        }

        if (badge) {

            badge.textContent =
                "PROTECTED";

        }

        if (message) {

            message.textContent =
                "Firewall protection is active.";

        }

    }

    else {

        if (firewallText) {

            firewallText.textContent =
                "FIREWALL OFF";

        }

        if (badge) {

            badge.textContent =
                "WARNING";

        }

        if (message) {

            message.textContent =
                "Firewall protection is currently disabled.";

        }

    }

}


/* ==========================================================
   SECURITY EVENTS
========================================================== */

function updateSecurityEvents(logs) {

    const container =
        getElement("securityEvents");


    if (!container) {

        return;

    }


    let entries = [];


    if (
        logs &&
        Array.isArray(logs.entries)
    ) {

        entries =
            logs.entries;

    }


    if (!entries.length) {

        container.innerHTML = `
            <div class="sd-empty">
                No recent security events
            </div>
        `;

        return;

    }


    container.innerHTML =
        entries
            .slice(0, 5)
            .map(
                (entry) => {

                    const message =
                        firstValue(
                            entry,
                            [
                                "message",
                                "event",
                                "description"
                            ],
                            "Security event"
                        );


                    const category =
                        firstValue(
                            entry,
                            [
                                "category",
                                "type",
                                "level"
                            ],
                            "INFO"
                        );


                    const timestamp =
                        firstValue(
                            entry,
                            [
                                "timestamp",
                                "time",
                                "created_at"
                            ],
                            ""
                        );


                    return `

                        <div class="sd-event">

                            <div class="sd-event-icon">

                                <i class="fa-solid fa-shield-halved"></i>

                            </div>

                            <div class="sd-event-content">

                                <strong>
                                    ${escapeHtml(message)}
                                </strong>

                                <span>
                                    ${escapeHtml(
                                        String(category)
                                    )}
                                    ${timestamp
                                        ? " • " +
                                          escapeHtml(
                                              String(timestamp)
                                          )
                                        : ""}
                                </span>

                            </div>

                        </div>

                    `;

                }
            )
            .join("");

}


/* ==========================================================
   MAIN LOAD
========================================================== */

async function loadDashboard() {

    if (dashboardLoading) {

        return;

    }


    dashboardLoading = true;


    try {

        const data =
            await dashboardRequest(
                "/api/dashboard?_=" +
                Date.now()
            );


        if (!data || data.success === false) {

            throw new Error(
                data?.message ||
                "Unable to load dashboard data."
            );

        }


        updateSystem(
            data.system
        );


        updateNetwork(
            data.network
        );


        updateFirewall(
            data.firewall
        );


        updateSecurityEvents(
            data.logs
        );


    }

    catch (error) {

        console.error(
            "[Sentinel Dashboard]",
            error
        );

    }

    finally {

        dashboardLoading = false;

    }

}


/* ==========================================================
   START
========================================================== */

function startDashboard() {

    loadDashboard();


    if (dashboardTimer) {

        clearInterval(
            dashboardTimer
        );

    }


    dashboardTimer =
        setInterval(
            loadDashboard,
            DASHBOARD_REFRESH
        );

}


if (
    document.readyState ===
    "loading"
) {

    document.addEventListener(
        "DOMContentLoaded",
        startDashboard
    );

}

else {

    startDashboard();

}
