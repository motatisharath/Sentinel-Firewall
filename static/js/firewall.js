document.addEventListener("DOMContentLoaded", () => {
    "use strict";

    const $ = selector => document.querySelector(selector);

    const CATEGORY_NAMES = {
        social: "Social Media",
        streaming: "Streaming",
        gaming: "Gaming"
    };

    const STORAGE_KEY = "sentinelFirewallWebsiteCategoriesV1";

    const DEFAULT_SITES = [
        { domain: "instagram.com", category: "social" },
        { domain: "facebook.com", category: "social" },
        { domain: "tiktok.com", category: "social" },
        { domain: "reddit.com", category: "social" },
        { domain: "youtube.com", category: "streaming" },
        { domain: "netflix.com", category: "streaming" },
        { domain: "twitch.tv", category: "streaming" },
        { domain: "steampowered.com", category: "gaming" },
        { domain: "store.steampowered.com", category: "gaming" },
        { domain: "epicgames.com", category: "gaming" },
        { domain: "roblox.com", category: "gaming" }
    ];

    let categorySites = readCategorySites();
    let blockedDomains = [];
    let blockedIPs = [];
    let blockedPorts = [];

    function escapeHTML(value) {
        return String(value ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#039;");
    }

    function displayMessage(selector, message, success = true) {
        const box = $(selector);
        if (!box) {
            window.alert(message);
            return;
        }
        box.textContent = message;
        box.className = `fw-message ${success ? "success" : "error"}`;
        box.style.display = "block";
    }

    const showMessage = (message, success = true) =>
        displayMessage("#firewallMessage", message, success);

    const showCategoryMessage = (message, success = true) =>
        displayMessage("#categoryWebsiteMessage", message, success);

    const showWebsiteMessage = (message, success = true) =>
        displayMessage("#websiteBlockMessage", message, success);

    async function apiRequest(url, method = "GET", body = null) {
        const options = { method, headers: {} };

        if (body !== null) {
            options.headers["Content-Type"] = "application/json";
            options.body = JSON.stringify(body);
        }

        const response = await fetch(url, options);
        let data;

        try {
            data = await response.json();
        } catch {
            throw new Error(`Invalid server response (${response.status}).`);
        }

        if (!response.ok) {
            throw new Error(
                data.message || data.error || `Request failed (${response.status}).`
            );
        }

        return data;
    }

    function readCategorySites() {
        try {
            const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) || "null");

            if (Array.isArray(stored)) {
                return stored.filter(item =>
                    item &&
                    typeof item.domain === "string" &&
                    Object.prototype.hasOwnProperty.call(CATEGORY_NAMES, item.category)
                );
            }
        } catch (error) {
            console.warn("Could not read saved category list:", error);
        }

        return DEFAULT_SITES.map(item => ({ ...item }));
    }

    function saveCategorySites() {
        try {
            localStorage.setItem(STORAGE_KEY, JSON.stringify(categorySites));
            return true;
        } catch (error) {
            showCategoryMessage("Could not save the category list in this browser.", false);
            return false;
        }
    }

    function normalizeDomain(value) {
        let domain = String(value || "").trim().toLowerCase();
        domain = domain.replace(/^https?:\/\//, "");
        domain = domain.split(/[/?#]/)[0];
        domain = domain.replace(/\.$/, "");

        const pattern =
            /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))+$/;

        return pattern.test(domain) ? domain : null;
    }

    function domainIsBlocked(domain) {
        const normalized = String(domain).toLowerCase();
        return blockedDomains.some(item =>
            String(item).toLowerCase() === normalized
        );
    }

    function renderCategorySites() {
        const bodies = {
            social: "socialWebsitesBody",
            streaming: "streamingWebsitesBody",
            gaming: "gamingWebsitesBody"
        };

        Object.entries(bodies).forEach(([category, bodyId]) => {
            const body = document.getElementById(bodyId);
            const count = document.getElementById(category + "Count");

            const sites = categorySites
                .map((item, index) => ({ ...item, originalIndex: index }))
                .filter(item => item.category === category);

            if (count) {
                count.textContent =
                    `${sites.length} website${sites.length === 1 ? "" : "s"}`;
            }

            if (!body) return;

            if (!sites.length) {
                body.innerHTML =
                    '<tr><td colspan="3">No websites in this category yet.</td></tr>';
                return;
            }

            body.innerHTML = sites.map(item => {
                const blocked = domainIsBlocked(item.domain);

                return `
                    <tr>
                        <td><code>${escapeHTML(item.domain)}</code></td>
                        <td><span class="fw-pill ${blocked ? "fw-pill-blocked" : "fw-pill-open"}">
                            ${blocked ? "Blocked" : "Not blocked"}
                        </span></td>
                        <td><div class="fw-actions">
                            <button type="button" class="fw-btn"
                                data-action="toggle-site"
                                data-domain="${escapeHTML(item.domain)}"
                                data-blocked="${blocked ? "true" : "false"}">
                                ${blocked ? "Unblock" : "Block"}
                            </button>
                            <button type="button" class="fw-btn"
                                data-action="remove-site"
                                data-index="${item.originalIndex}">Remove</button>
                        </div></td>
                    </tr>`;
            }).join("");
        });
    }

    function renderBlockedIPs() {
        const body = $("#blockedIpBody");
        if (!body) return;

        if (!blockedIPs.length) {
            body.innerHTML = '<tr><td colspan="2">No blocked IP addresses.</td></tr>';
            return;
        }

        body.innerHTML = blockedIPs.map(ip => `
            <tr><td>${escapeHTML(ip)}</td><td>
                <button type="button" class="fw-btn fw-green"
                    data-action="unblock-ip" data-ip="${escapeHTML(ip)}">Unblock</button>
            </td></tr>
        `).join("");
    }

    function renderBlockedDomains() {
        const body = $("#blockedDomainsBody");
        if (!body) return;

        if (!blockedDomains.length) {
            body.innerHTML = '<tr><td colspan="2">No blocked websites reported by Sentinel.</td></tr>';
            return;
        }

        body.innerHTML = blockedDomains.map(domain => `
            <tr><td>${escapeHTML(domain)}</td><td>
                <button type="button" class="fw-btn fw-green"
                    data-action="unblock-domain" data-domain="${escapeHTML(domain)}">Unblock</button>
            </td></tr>
        `).join("");
    }

    function renderBlockedPorts() {
        const body = $("#blockedPortBody");
        if (!body) return;

        if (!blockedPorts.length) {
            body.innerHTML = '<tr><td colspan="2">No blocked ports reported by Sentinel.</td></tr>';
            return;
        }

        body.innerHTML = blockedPorts.map(port => `
            <tr><td>${escapeHTML(port)}</td><td>
                <button type="button" class="fw-btn fw-green"
                    data-action="unblock-port" data-port="${escapeHTML(port)}">Unblock</button>
            </td></tr>
        `).join("");
    }

    function updateStatus(data) {
        const running = Boolean(data.running);

        if ($("#firewallStatus")) {
            $("#firewallStatus").textContent = running ? "Running" : "Disabled";
        }
        if ($("#rulesCount")) {
            $("#rulesCount").textContent = data.sentinel_rule_count || 0;
        }
        if ($("#blockedToday")) {
            $("#blockedToday").textContent =
                data.blocked_ip_count ?? (data.blocked_ips || []).length;
        }
        if ($("#blockedPortCount")) {
            $("#blockedPortCount").textContent = blockedPorts.length;
        }

        const toggle = $("#firewallToggle");
        if (toggle) {
            toggle.textContent = running ? "Firewall ON" : "Firewall OFF";
            toggle.className = `fw-btn ${running ? "fw-green" : "fw-blue"}`;
        }
    }

    async function loadFirewall() {
        try {
            const data = await apiRequest("/api/firewall");

            blockedIPs = Array.isArray(data.blocked_ips) ? data.blocked_ips : [];
            blockedDomains = Array.isArray(data.blocked_domains) ? data.blocked_domains : [];
            blockedPorts = Array.isArray(data.blocked_ports) ? data.blocked_ports : [];

            updateStatus(data);
            renderBlockedIPs();
            renderBlockedDomains();
            renderBlockedPorts();
            renderCategorySites();
        } catch (error) {
            console.error("Firewall load error:", error);
            showMessage(`Unable to load firewall status: ${error.message}`, false);
        }
    }

    async function blockIP(ip) {
        const result = await apiRequest("/api/firewall/block-ip", "POST", { ip });
        if (!result.success) throw new Error(result.message || "Failed to block IP.");

        showMessage(result.message || `${ip} blocked successfully.`);
        $("#blockIpInput").value = "";
        await loadFirewall();
    }

    async function unblockIP(ip) {
        const result = await apiRequest("/api/firewall/allow-ip", "POST", { ip });
        if (!result.success) throw new Error(result.message || "Failed to unblock IP.");

        showMessage(result.message || `${ip} unblocked successfully.`);
        await loadFirewall();
    }

    async function blockPort(port) {
        const result = await apiRequest("/api/firewall/block-port", "POST", { port });
        if (!result.success) throw new Error(result.message || "Failed to block port.");

        showMessage(result.message || `Port ${port} blocked successfully.`);
        $("#blockPortInput").value = "";
        await loadFirewall();
    }

    async function unblockPort(port) {
        const result = await apiRequest(
            "/api/firewall/allow-port", "POST", { port: Number(port) }
        );
        if (!result.success) throw new Error(result.message || "Failed to unblock port.");

        showMessage(result.message || `Port ${port} unblocked successfully.`);
        await loadFirewall();
    }

    async function blockDomain(domain, messageTarget = "category") {
        const result = await apiRequest(
            "/api/firewall/block-domain", "POST", { domain }
        );

        if (!result.success) {
            throw new Error(result.message || `Failed to block ${domain}.`);
        }

        const message = result.message || `${domain} block request succeeded.`;
        if (messageTarget === "website") showWebsiteMessage(message);
        else showCategoryMessage(message);

        await loadFirewall();
    }

    async function unblockDomain(domain, messageTarget = "category") {
        const result = await apiRequest(
            "/api/firewall/allow-domain", "POST", { domain }
        );

        if (!result.success) {
            throw new Error(result.message || `Failed to unblock ${domain}.`);
        }

        const message = result.message || `${domain} unblock request succeeded.`;
        if (messageTarget === "website") showWebsiteMessage(message);
        else showCategoryMessage(message);

        await loadFirewall();
    }

    async function changeFirewallState(action, confirmation = null) {
        if (confirmation && !window.confirm(confirmation)) return;

        try {
            const result = await apiRequest(`/api/firewall/${action}`, "POST");
            if (!result.success) {
                throw new Error(result.message || `Could not ${action} firewall.`);
            }

            showMessage(result.message || `Firewall ${action} request completed.`);
            await loadFirewall();
        } catch (error) {
            showMessage(error.message, false);
        }
    }

    async function runCategoryAction(category, shouldBlock) {
        const sites = categorySites.filter(item => item.category === category);

        if (!sites.length) {
            showCategoryMessage(`No websites are listed in ${CATEGORY_NAMES[category]}.`, false);
            return;
        }

        const verb = shouldBlock ? "Block" : "Unblock";
        if (!window.confirm(
            `${verb} all ${sites.length} website(s) in ${CATEGORY_NAMES[category]}?`
        )) return;

        let succeeded = 0;
        const failures = [];

        for (const item of sites) {
            try {
                const result = await apiRequest(
                    shouldBlock
                        ? "/api/firewall/block-domain"
                        : "/api/firewall/allow-domain",
                    "POST",
                    { domain: item.domain }
                );

                if (result.success) succeeded++;
                else failures.push(item.domain);
            } catch (error) {
                failures.push(item.domain);
            }
        }

        await loadFirewall();

        if (failures.length) {
            showCategoryMessage(
                `${verb} finished: ${succeeded}/${sites.length} succeeded. Failed: ${failures.join(", ")}`,
                false
            );
        } else {
            showCategoryMessage(
                `${succeeded} website(s) in ${CATEGORY_NAMES[category]} ${shouldBlock ? "blocked" : "unblocked"}.`
            );
        }
    }

    // Standalone website blocker: no category assignment required.
    $("#blockWebsiteForm")?.addEventListener("submit", async event => {
        event.preventDefault();

        const input = $("#blockWebsiteInput");
        const domain = normalizeDomain(input?.value);

        if (!domain) {
            showWebsiteMessage("Enter a valid domain, such as example.com.", false);
            input?.focus();
            return;
        }

        const button = event.submitter;
        if (button) button.disabled = true;

        try {
            await blockDomain(domain, "website");
            input.value = "";
        } catch (error) {
            showWebsiteMessage(error.message, false);
        } finally {
            if (button) button.disabled = false;
        }
    });

    $("#categoryWebsiteForm")?.addEventListener("submit", event => {
        event.preventDefault();

        const input = $("#categoryWebsiteInput");
        const domain = normalizeDomain(input?.value);
        const category = $("#websiteCategorySelect")?.value;

        if (!domain) {
            showCategoryMessage("Enter a valid domain, such as example.com.", false);
            input?.focus();
            return;
        }

        if (!Object.prototype.hasOwnProperty.call(CATEGORY_NAMES, category)) {
            showCategoryMessage("Choose a valid category.", false);
            return;
        }

        const existing = categorySites.find(item => item.domain === domain);
        if (existing) existing.category = category;
        else categorySites.push({ domain, category });

        if (saveCategorySites()) {
            input.value = "";
            renderCategorySites();

            const details = $({
                social: "#socialCategory",
                streaming: "#streamingCategory",
                gaming: "#gamingCategory"
            }[category]);

            if (details) details.open = true;

            showCategoryMessage(
                `${domain} added to ${CATEGORY_NAMES[category]}. Click Block to enforce it.`
            );
        }
    });

    document.addEventListener("click", async event => {
        const button = event.target.closest("[data-action]");
        if (!button) return;

        const action = button.dataset.action;
        button.disabled = true;

        try {
            if (action === "toggle-site") {
                if (button.dataset.blocked === "true") {
                    await unblockDomain(button.dataset.domain);
                } else {
                    await blockDomain(button.dataset.domain);
                }
            }

            if (action === "remove-site") {
                const index = Number(button.dataset.index);
                const item = categorySites[index];
                if (!item) return;

                const warning = domainIsBlocked(item.domain)
                    ? `${item.domain} is blocked. Remove it from the category list only? The firewall rule will remain.`
                    : `Remove ${item.domain} from this category?`;

                if (!window.confirm(warning)) return;

                categorySites.splice(index, 1);
                if (saveCategorySites()) {
                    renderCategorySites();
                    showCategoryMessage(`${item.domain} removed from the category list.`);
                }
            }

            if (action === "unblock-ip") await unblockIP(button.dataset.ip);
            if (action === "unblock-domain") await unblockDomain(button.dataset.domain);
            if (action === "unblock-port") await unblockPort(button.dataset.port);
        } catch (error) {
            showMessage(error.message || "The requested action failed.", false);
        } finally {
            button.disabled = false;
        }
    });

    document.querySelectorAll(".category-block-all").forEach(button => {
        button.addEventListener("click", () => runCategoryAction(button.dataset.category, true));
    });

    document.querySelectorAll(".category-unblock-all").forEach(button => {
        button.addEventListener("click", () => runCategoryAction(button.dataset.category, false));
    });

    $("#blockIpButton")?.addEventListener("click", async () => {
        const ip = $("#blockIpInput")?.value.trim();
        if (!ip) return showMessage("Enter an IP address first.", false);

        try {
            await blockIP(ip);
        } catch (error) {
            showMessage(error.message, false);
        }
    });

    $("#blockPortButton")?.addEventListener("click", async () => {
        const value = $("#blockPortInput")?.value.trim();
        const port = Number(value);

        if (!value || !Number.isInteger(port) || port < 1 || port > 65535) {
            return showMessage("Enter a valid port from 1 to 65535.", false);
        }

        try {
            await blockPort(port);
        } catch (error) {
            showMessage(error.message, false);
        }
    });

    $("#enableFirewall")?.addEventListener("click", () => changeFirewallState("enable"));

    $("#disableFirewall")?.addEventListener("click", () =>
        changeFirewallState("disable", "Disable Sentinel Firewall? This can reduce protection.")
    );

    $("#restartFirewall")?.addEventListener("click", () =>
        changeFirewallState("restart", "Restart the Sentinel firewall?")
    );

    $("#resetFirewall")?.addEventListener("click", () =>
        changeFirewallState("reset", "Reset all Sentinel firewall rules? This may remove active protections.")
    );

    $("#refreshFirewall")?.addEventListener("click", loadFirewall);

    $("#firewallToggle")?.addEventListener("click", async () => {
        try {
            const data = await apiRequest("/api/firewall");
            await changeFirewallState(
                data.running ? "disable" : "enable",
                data.running ? "Disable Sentinel Firewall?" : "Enable Sentinel Firewall?"
            );
        } catch (error) {
            showMessage(error.message, false);
        }
    });

    renderCategorySites();
    loadFirewall();
});