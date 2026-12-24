"use strict";

/* ==========================================================
   SENTINEL FIREWALL — SECURITY INTELLIGENCE
   Local rule-based intelligence. No cloud AI or LLM.
   ========================================================== */

(() => {
    const REFRESH_INTERVAL = 5000;
    const TRAFFIC_REFRESH_INTERVAL = 10000;
    const MAX_TRAFFIC_DESTINATIONS = 8;
    const MAX_SECURITY_EVENTS = 50;

    let refreshTimer = null;
    let trafficTimer = null;
    let isRefreshing = false;
    let isRefreshingTraffic = false;

    const $ = (id) => document.getElementById(id);

    /* ------------------------------------------------------
       Safe DOM helpers
       ------------------------------------------------------ */

    function setText(id, value) {
        const element = $(id);
        if (element) {
            element.textContent =
                value === undefined || value === null
                    ? "—"
                    : String(value);
        }
    }

    function escapeHTML(value) {
        return String(value ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    async function fetchJSON(url, options = {}) {
        const response = await fetch(url, {
            cache: "no-store",
            credentials: "same-origin",
            ...options,
            headers: {
                Accept: "application/json",
                ...(options.headers || {})
            }
        });

        if (response.status === 401) {
            window.location.href =
                "/login?next=" +
                encodeURIComponent(window.location.pathname);
            throw new Error("Authentication required.");
        }

        if (!response.ok) {
            throw new Error(`Request failed: HTTP ${response.status}`);
        }

        return response.json();
    }

    function formatTime(value) {
        if (!value) return "—";

        const date = new Date(value);

        if (Number.isNaN(date.getTime())) {
            return String(value);
        }

        return date.toLocaleString();
    }

    function formatNumber(value) {
        const number = Number(value);
        return Number.isFinite(number)
            ? number.toLocaleString()
            : "0";
    }

    /* ------------------------------------------------------
       Threat-level presentation
       ------------------------------------------------------ */

    function normalizeLevel(value) {
        const level = String(value || "NORMAL").toUpperCase();

        if (["CRITICAL", "HIGH", "MEDIUM", "LOW", "NORMAL"].includes(level)) {
            return level;
        }

        if (level === "ELEVATED") return "MEDIUM";
        if (level === "SAFE") return "NORMAL";

        return "NORMAL";
    }

    function applyThreatLevel(level) {
        const threatElement = $("threatLevel");
        const statusElement = $("securityStatus");

        const normalized = normalizeLevel(level);

        [threatElement, statusElement].forEach((element) => {
            if (!element) return;

            element.textContent = normalized;
            element.classList.remove(
                "threat-normal",
                "threat-low",
                "threat-medium",
                "threat-high",
                "threat-critical"
            );

            element.classList.add(
                `threat-${normalized.toLowerCase()}`
            );
        });
    }

    function setEngineStatus(active, label = "") {
        const badge = $("engineStatusBadge");
        const status = $("engineStatus");

        if (status) {
            status.textContent =
                label || (active ? "ENGINE ACTIVE" : "ENGINE UNAVAILABLE");
        }

        if (badge) {
            badge.classList.toggle("status-offline", !active);
            badge.classList.toggle("status-online", active);
        }
    }

    /* ------------------------------------------------------
       Security recommendations
       ------------------------------------------------------ */

    function defaultRecommendations() {
        return [
            {
                title: "Review unfamiliar destinations",
                description:
                    "Check unexpected IP addresses and domains in traffic analysis before creating firewall rules.",
                icon: "⌕"
            },
            {
                title: "Investigate repeated connection attempts",
                description:
                    "Review port-scan, SYN-flood and connection-rate events alongside their timestamps and source addresses.",
                icon: "⚠"
            },
            {
                title: "Keep protection enabled",
                description:
                    "Verify that the firewall service and its rules remain active after changing network settings.",
                icon: "🛡"
            }
        ];
    }

    function normalizeRecommendations(data) {
        if (Array.isArray(data)) {
            return data.map((item) => {
                if (typeof item === "string") {
                    return {
                        title: item,
                        description: "Review this recommendation and verify it against your network.",
                        icon: "✓"
                    };
                }

                return {
                    title:
                        item.title ||
                        item.recommendation ||
                        item.name ||
                        "Security recommendation",
                    description:
                        item.description ||
                        item.details ||
                        item.message ||
                        "Review this recommendation and verify it against your network.",
                    icon: item.icon || "✓"
                };
            });
        }

        return defaultRecommendations();
    }

    function renderRecommendations(recommendations) {
        const container = $("recommendations");
        if (!container) return;

        const items = normalizeRecommendations(recommendations);

        if (items.length === 0) {
            container.innerHTML = `
                <div class="si-empty-state">
                    No additional recommendations are available.
                </div>`;
            return;
        }

        container.innerHTML = items.map((item) => `
            <article class="security-recommendation">
                <div class="recommendation-icon">
                    ${escapeHTML(item.icon)}
                </div>
                <div>
                    <strong>${escapeHTML(item.title)}</strong>
                    <p>${escapeHTML(item.description)}</p>
                </div>
            </article>
        `).join("");
    }

    function renderTrafficRecommendations(destinations) {
        const container = $("trafficRecommendations");
        if (!container) return;

        const items = [];

        if (destinations.length > 0) {
            items.push({
                title: "Review the most active destinations",
                description:
                    "The list is ranked by observed packet counts. High traffic alone does not mean a destination is malicious.",
                icon: "↗"
            });
        } else {
            items.push({
                title: "Collect enough traffic data",
                description:
                    "No destination records were available. Generate ordinary network traffic and refresh the analysis.",
                icon: "⌕"
            });
        }

        items.push({
            title: "Investigate unknown destinations",
            description:
                "Check the IP address and any observed domain against a trusted source before blocking it.",
            icon: "⚠"
        });

        items.push({
            title: "Use category controls carefully",
            description:
                "Social media, streaming and gaming category rules can affect shared domains. Test them and verify the results.",
            icon: "🛡"
        });

        container.innerHTML = items.map((item, index) => `
            <article class="si-tip">
                <span class="si-tip-number">${index + 1}</span>
                <div>
                    <strong>${escapeHTML(item.title)}</strong>
                    <p>${escapeHTML(item.description)}</p>
                </div>
            </article>
        `).join("");
    }

    /* ------------------------------------------------------
       Current security analysis
       ------------------------------------------------------ */

    function renderCurrentAnalysis(data) {
        const container = $("currentAnalysis");
        if (!container) return;

        const analysis =
            data.analysis ||
            data.current_analysis ||
            data.result ||
            {};

        const title =
            analysis.title ||
            analysis.headline ||
            analysis.name ||
            "";

        const message =
            analysis.description ||
            analysis.message ||
            analysis.summary ||
            (typeof analysis === "string" ? analysis : "");

        const activeThreats =
            data.active_threats ??
            data.active_events ??
            data.activeEvents ??
            0;

        if (!title && !message && Number(activeThreats) === 0) {
            container.innerHTML = `
                <div class="security-protected-state">
                    <div class="protected-icon">✓</div>
                    <h3>No Active Threats</h3>
                    <p>
                        Sentinel has not reported active security events.
                        Continue monitoring traffic and review unfamiliar destinations.
                    </p>
                    <div class="protected-badge">SYSTEM PROTECTED</div>
                </div>`;
            return;
        }

        container.innerHTML = `
            <div>
                <h3 style="color:#f1f5f9;margin:0 0 10px;font-size:20px;">
                    ${escapeHTML(title || "Security activity detected")}
                </h3>
                <p style="color:#9bb1d1;margin:0;line-height:1.7;font-size:13px;">
                    ${escapeHTML(message || "Review the event history for additional details.")}
                </p>
            </div>`;
    }

    /* ------------------------------------------------------
       Security events
       ------------------------------------------------------ */

    function extractEvents(data) {
        if (Array.isArray(data)) return data;

        if (Array.isArray(data.events)) return data.events;
        if (Array.isArray(data.security_events)) return data.security_events;
        if (Array.isArray(data.event_history)) return data.event_history;

        if (data.summary && Array.isArray(data.summary.events)) {
            return data.summary.events;
        }

        return [];
    }

    function renderSecurityEvents(events) {
        const tbody = $("securityEventsTable");
        if (!tbody) return;

        if (!events.length) {
            tbody.innerHTML = `
                <tr>
                    <td colspan="6" class="security-table-empty">
                        No security events detected.
                    </td>
                </tr>`;
            return;
        }

        tbody.innerHTML = events
            .slice(-MAX_SECURITY_EVENTS)
            .reverse()
            .map((event) => {
                const timestamp =
                    event.timestamp ||
                    event.time ||
                    event.created_at ||
                    event.epoch;

                const type =
                    event.type ||
                    event.attack_type ||
                    event.event_type ||
                    "SECURITY EVENT";

                const severity =
                    event.severity ||
                    event.level ||
                    "—";

                const source =
                    event.source_ip ||
                    event.src_ip ||
                    event.source ||
                    "—";

                const action =
                    event.action ||
                    event.response ||
                    "RECORDED";

                const duration =
                    event.duration === undefined ||
                    event.duration === null
                        ? "—"
                        : `${event.duration}s`;

                return `
                    <tr>
                        <td>${escapeHTML(formatTime(timestamp))}</td>
                        <td>${escapeHTML(type)}</td>
                        <td>${escapeHTML(severity)}</td>
                        <td>${escapeHTML(source)}</td>
                        <td>${escapeHTML(action)}</td>
                        <td>${escapeHTML(duration)}</td>
                    </tr>`;
            })
            .join("");
    }

    /* ------------------------------------------------------
       Attack counters
       ------------------------------------------------------ */

    function findCount(data, candidates) {
        for (const key of candidates) {
            if (data[key] !== undefined && data[key] !== null) {
                return data[key];
            }
        }

        return 0;
    }

    function updateAttackCounters(data) {
        const counters =
            data.attack_breakdown ||
            data.attack_counts ||
            data.detection_counts ||
            data.attacks ||
            data.attack_types ||
            {};

        setText("portScanCount", formatNumber(
            counters.PORT_SCAN ??
            counters.port_scan ??
            counters.port_scans ??
            0
        ));

        setText("synFloodCount", formatNumber(
            counters.SYN_FLOOD ??
            counters.syn_flood ??
            counters.syn_floods ??
            0
        ));

        setText("connectionRateCount", formatNumber(
            counters.EXCESSIVE_CONNECTION_RATE ??
            counters.excessive_connection_rate ??
            counters.connection_rate ??
            0
        ));
    }

    /* ------------------------------------------------------
       Main intelligence API
       ------------------------------------------------------ */

    
    async function refreshSecurityIntelligence() {
        if (isRefreshing) return;

        isRefreshing = true;

        const button = $("refreshIntelligenceBtn");

        if (button) {
            button.disabled = true;
            button.textContent = "Refreshing…";
        }

        try {
            const [statusResult, analysisResult] =
                await Promise.allSettled([
                    fetchJSON("/api/security-intelligence/status"),
                    fetchJSON("/api/security-intelligence/analyze")
                ]);

            // Update engine information from the status endpoint.
            if (statusResult.status === "fulfilled") {
                const status = statusResult.value || {};
                const engine = status.engine || {};

                setEngineStatus(
                    status.active ?? status.enabled ?? true
                );

                setText(
                    "engineName",
                    status.name ||
                    status.engine_name ||
                    engine.name ||
                    "Sentinel Local Security Intelligence"
                );

                setText(
                    "engineVersion",
                    status.version || engine.version || "1.0"
                );

                setText(
                    "engineMode",
                    status.mode || engine.mode || "LOCAL_RULE_BASED"
                );

                setText("externalAI", "Disabled");
                setText("llmStatus", "Disabled");
                setText("cloudAPI", "Disabled");
            } else {
                console.error(
                    "Security Intelligence status error:",
                    statusResult.reason
                );
                setEngineStatus(false);
            }

            // Threat data, counters and events come from ANALYZE.
            if (analysisResult.status === "fulfilled") {
                const data = analysisResult.value || {};
                const threat = data.threat || {};

                const level =
                    threat.level ||
                    data.threat_level ||
                    data.level ||
                    "NORMAL";

                const score =
                    threat.score ??
                    data.threat_score ??
                    data.score ??
                    0;

                const events = Array.isArray(data.events)
                    ? data.events
                    : [];

                const activeEvents =
                    data.active_events ??
                    data.active_threats ??
                    events.length;

                applyThreatLevel(level);
                setText("threatScore", formatNumber(score));
                setText("activeEvents", formatNumber(activeEvents));

                updateAttackCounters(data);

                renderCurrentAnalysis(data);
                renderSecurityEvents(events);

                if (Array.isArray(data.recommendations)) {
                    renderRecommendations(data.recommendations);
                }
            } else {
                console.error(
                    "Security Intelligence analysis error:",
                    analysisResult.reason
                );

                setEngineStatus(
                    statusResult.status === "fulfilled",
                    "ANALYSIS UNAVAILABLE"
                );
            }
        } catch (error) {
            console.error("Security Intelligence error:", error);
            setEngineStatus(false, "ENGINE UNAVAILABLE");
        } finally {
            isRefreshing = false;

            if (button) {
                button.disabled = false;
                button.textContent = "↻ Refresh Analysis";
            }
        }
    }


    /* ------------------------------------------------------
       Traffic data normalization
       ------------------------------------------------------ */

    function extractTrafficRows(data) {
        if (Array.isArray(data)) return data;

        const possibleArrays = [
            data.top_traffic,
            data.top_packets,
            data.traffic,
            data.entries,
            data.destinations,
            data.flows,
            data.packets,
            data.data
        ];

        for (const value of possibleArrays) {
            if (Array.isArray(value)) return value;
        }

        if (data.traffic && Array.isArray(data.traffic.entries)) {
            return data.traffic.entries;
        }

        return [];
    }

    function getDestination(row) {
        return (
            row.domain ||
            row.hostname ||
            row.host ||
            row.destination_domain ||
            row.dst_domain ||
            row.destination ||
            row.destination_ip ||
            row.dst_ip ||
            row.ip ||
            row.address ||
            row.remote_ip ||
            ""
        );
    }

    function getPacketCount(row) {
        const value =
            row.packets ??
            row.packet_count ??
            row.count ??
            row.total_packets ??
            row.packets_sent ??
            row.packets_received ??
            0;

        const number = Number(value);

        return Number.isFinite(number) && number >= 0
            ? number
            : 0;
    }

    function getDomainLabel(row, destination) {
        const domain =
            row.domain ||
            row.hostname ||
            row.host ||
            row.destination_domain ||
            row.dst_domain;

        if (domain) return String(domain);

        return destination
            ? `${destination} (IP address)`
            : "Unknown destination";
    }

    /* ------------------------------------------------------
       Render top traffic destinations
       ------------------------------------------------------ */

    function renderTopTrafficSites(rows) {
        const container = $("topTrafficSites");
        if (!container) return;

        const normalized = rows
            .map((row) => {
                const destination = getDestination(row);

                return {
                    destination,
                    label: getDomainLabel(row, destination),
                    packets: getPacketCount(row),
                    bytes: Number(
                        row.bytes ??
                        row.byte_count ??
                        row.total_bytes ??
                        0
                    ) || 0
                };
            })
            .filter((row) => row.destination)
            .sort((a, b) => b.packets - a.packets)
            .slice(0, MAX_TRAFFIC_DESTINATIONS);

        if (!normalized.length) {
            container.innerHTML = `
                <div class="si-empty-state">
                    No traffic destination data is available yet.
                    Generate network traffic and refresh this section.
                </div>`;
            renderTrafficRecommendations([]);
            return;
        }

        container.innerHTML = normalized.map((row) => `
            <article class="si-site-row">
                <div>
                    <div class="si-site-name">
                        ${escapeHTML(row.label)}
                    </div>
                    <div class="si-site-ip">
                        ${escapeHTML(row.destination)}
                    </div>
                </div>
                <div class="si-site-count">
                    ${formatNumber(row.packets)}
                    <small>packets</small>
                </div>
            </article>
        `).join("");

        renderTrafficRecommendations(normalized);

        setText(
            "trafficAnalysisUpdated",
            `Updated ${new Date().toLocaleTimeString()}. Ranking is based on packet counts returned by the monitoring API.`
        );
    }

    async function refreshTrafficAnalysis() {
        if (isRefreshingTraffic) return;

        isRefreshingTraffic = true;

        try {
            const data = await fetchJSON("/api/traffic");
            const rows = extractTrafficRows(data || {});

            renderTopTrafficSites(rows);
        } catch (error) {
            console.error("Traffic analysis error:", error);

            const container = $("topTrafficSites");
            if (container) {
                container.innerHTML = `
                    <div class="si-empty-state">
                        Unable to load traffic data.
                        Verify that the /api/traffic endpoint is available to your administrator session.
                    </div>`;
            }

            setText(
                "trafficAnalysisUpdated",
                "Traffic analysis could not be refreshed."
            );
        } finally {
            isRefreshingTraffic = false;
        }
    }

    /* ------------------------------------------------------
       Event handlers and startup
       ------------------------------------------------------ */

    function bindEvents() {
        const explorer = $("trafficAnalysisExplorer");

        if (explorer) {
            explorer.addEventListener("toggle", () => {
                if (explorer.open) {
                    refreshTrafficAnalysis();
                }
            });
        }

        const button = $("refreshIntelligenceBtn");

        if (button) {
            button.addEventListener(
                "click",
                refreshSecurityIntelligence
            );
        }
    }

    function start() {
        bindEvents();

        refreshSecurityIntelligence();

        const explorer = $("trafficAnalysisExplorer");

        if (explorer && explorer.open) {
            refreshTrafficAnalysis();
        }

        refreshTimer = window.setInterval(
            refreshSecurityIntelligence,
            REFRESH_INTERVAL
        );

        trafficTimer = window.setInterval(() => {
            const details = $("trafficAnalysisExplorer");

            if (details && details.open) {
                refreshTrafficAnalysis();
            }
        }, TRAFFIC_REFRESH_INTERVAL);
    }

    document.addEventListener("DOMContentLoaded", start);

    // The inline button handler in the template uses this function.
    window.refreshSecurityIntelligence = refreshSecurityIntelligence;

    // Expose cleanup for page navigation or manual testing.
    window.stopSecurityIntelligenceRefresh = function () {
        if (refreshTimer !== null) {
            window.clearInterval(refreshTimer);
            refreshTimer = null;
        }

        if (trafficTimer !== null) {
            window.clearInterval(trafficTimer);
            trafficTimer = null;
        }
    };
})();