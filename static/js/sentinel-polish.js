/* Presentation-only helpers; never call firewall or monitoring APIs. */
(() => {
    "use strict";
    function applyState(element, target) {
        if (!element || !target) return;
        const value = element.textContent.trim().toUpperCase();
        const off = /\b(OFF|OFFLINE|DISABLED|INACTIVE|UNAVAILABLE)\b/.test(value);
        const warning = /\b(WARNING|CHECKING|UNKNOWN|PENDING|LOADING)\b/.test(value);
        target.classList.toggle("ui-offline", off);
        target.classList.toggle("ui-warning", !off && warning);
    }
    function watch(element, target) {
        if (!element || !target) return;
        const sync = () => applyState(element, target);
        sync();
        new MutationObserver(sync).observe(element, {childList:true,characterData:true,subtree:true});
    }
    document.addEventListener("DOMContentLoaded", () => {
        const firewall = document.getElementById("dashboardFirewallText");
        // Existing template shows ACTIVE before a backend response; use a neutral placeholder.
        if (firewall && firewall.textContent.trim() === "FIREWALL ACTIVE") {
            firewall.textContent = "CHECKING";
        }
        watch(firewall, firewall?.closest(".sd-live"));
        const badge = document.getElementById("securityBadge");
        watch(badge, badge);
        document.querySelector(".sidebar li.active a")?.setAttribute("aria-current", "page");
        const loginStatus = document.querySelector(".sentinel-login .security-status");
        if (loginStatus) {
            const dot = loginStatus.querySelector(".status-dot");
            loginStatus.replaceChildren();
            if (dot) loginStatus.append(dot);
            loginStatus.append(" Sign in to manage Sentinel");
        }
    });
})();
