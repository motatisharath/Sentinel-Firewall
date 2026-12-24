document.addEventListener("DOMContentLoaded", () => {

    /*
     * =========================================================
     * SENTINEL FIREWALL
     * Devices Page
     *
     * Features:
     * - Raspberry Pi device telemetry
     * - Sentinel device monitoring
     * - Live device tiles
     * - Traffic statistics
     * - Firewall blocked status
     * - Block / unblock device
     * - Device details modal
     * - Automatic refresh
     * - Safe protected infrastructure
     * =========================================================
     */


    // =========================================================
    // CONFIGURATION
    // =========================================================

    const REFRESH_INTERVAL = 2000;

    /*
     * Never allow the Devices page to block
     * the Sentinel gateway or Raspberry Pi.
     */
    const PROTECTED_IPS = new Set([
        "10.50.0.1",      // Sentinel gateway
        "10.50.0.58"      // Raspberry Pi
    ]);


    // =========================================================
    // STATE
    // =========================================================

    let devices = [];

    let blockedIPs = new Set();

    let loading = false;


    // =========================================================
    // DOM
    // =========================================================

    const deviceCount =
        document.getElementById("deviceCount");

    const onlineDevices =
        document.getElementById("onlineDevices");

    const blockedDevices =
        document.getElementById("blockedDevices");

    const deviceTraffic =
        document.getElementById("deviceTraffic");

    const deviceTable =
        document.getElementById("deviceTable");

    const refreshButton =
        document.getElementById("refreshDevices");

    const lastUpdated =
        document.getElementById("devicesLastUpdated");

    const errorBox =
        document.getElementById("devicesError");

    const modal =
        document.getElementById("deviceModal");

    const modalContent =
        document.getElementById("deviceModalContent");

    const closeModal =
        document.getElementById("closeDeviceModal");


    // =========================================================
    // BASIC HELPERS
    // =========================================================

    function escapeHtml(value) {

        return String(value ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#039;");
    }


    function formatNumber(value) {

        return (
            Number(value) || 0
        ).toLocaleString();
    }


    function formatBytes(value) {

        const bytes =
            Number(value) || 0;


        if (bytes < 1024) {

            return `${bytes} B`;
        }


        if (bytes < 1024 * 1024) {

            return `${(
                bytes / 1024
            ).toFixed(2)} KB`;
        }


        if (bytes < 1024 * 1024 * 1024) {

            return `${(
                bytes /
                (1024 * 1024)
            ).toFixed(2)} MB`;
        }


        return `${(
            bytes /
            (1024 * 1024 * 1024)
        ).toFixed(2)} GB`;
    }


    function formatTime(seconds) {

        const total =
            Math.max(
                0,
                Number(seconds) || 0
            );


        const hours =
            Math.floor(
                total / 3600
            );


        const minutes =
            Math.floor(
                (total % 3600) / 60
            );


        const remainingSeconds =
            total % 60;


        if (hours > 0) {

            return (
                `${hours}h ` +
                `${minutes}m`
            );
        }


        return (
            `${minutes}m ` +
            `${remainingSeconds}s`
        );
    }


    // =========================================================
    // DEVICE HELPERS
    // =========================================================

    function isProtected(device) {

        return PROTECTED_IPS.has(
            String(device?.ip || "")
        );
    }


    function getState(device) {

        const ip =
            String(
                device?.ip || ""
            );


        /*
         * Firewall state takes priority.
         */
        if (
            blockedIPs.has(ip)
        ) {
            return "BLOCKED";
        }


        const state =
            String(
                device?.state ||
                device?.status ||
                ""
            ).toUpperCase();


        if (
            state === "CONNECTED" ||
            state === "ONLINE" ||
            state === "UP"
        ) {

            return "ONLINE";
        }


        return "OFFLINE";
    }


    function getIcon(device) {

        const name =
            String(
                device?.hostname || ""
            ).toLowerCase();


        if (
            name.includes("s25") ||
            name.includes("phone") ||
            name.includes("android") ||
            name.includes("iphone")
        ) {

            return "fa-mobile-screen-button";
        }


        if (
            name.includes("raspberry") ||
            name.includes("sentinel-pi") ||
            name === "pi" ||
            name.includes("pi")
        ) {

            return "fa-microchip";
        }


        if (
            name.includes("pc") ||
            name.includes("desktop")
        ) {

            return "fa-desktop";
        }


        return "fa-laptop";
    }


    // =========================================================
    // GENERIC API REQUEST
    // =========================================================

    async function request(
        url,
        options = {}
    ) {

        const response =
            await fetch(
                url,
                {
                    credentials: "same-origin",
                    cache: "no-store",
                    ...options
                }
            );


        let data = null;


        try {

            data =
                await response.json();

        }

        catch {

            throw new Error(
                `Invalid server response (${response.status})`
            );
        }


        if (!response.ok) {

            throw new Error(
                data?.message ||
                `Request failed (${response.status})`
            );
        }


        return data;
    }


    // =========================================================
    // LOAD DEVICES
    // =========================================================

    async function loadDeviceData() {

        const data =
            await request(
                "/api/device-traffic"
            );


        if (
            data?.success !== true
        ) {

            throw new Error(
                data?.message ||
                "Device data unavailable."
            );
        }


        return Array.isArray(
            data.devices
        )
            ? data.devices
            : [];
    }


    // =========================================================
    // LOAD FIREWALL STATUS
    // =========================================================

    async function loadFirewallData() {

        /*
         * IMPORTANT:
         *
         * /api/firewall returns the firewall
         * summary directly.
         *
         * It does NOT return:
         *
         *     success: true
         *
         * Therefore we only read blocked_ips.
         */

        const data =
            await request(
                "/api/firewall"
            );


        blockedIPs =
            new Set(
                Array.isArray(
                    data?.blocked_ips
                )
                    ? data.blocked_ips
                    : []
            );


        return data;
    }


    // =========================================================
    // SUMMARY
    // =========================================================

    function updateSummary() {

        const total =
            devices.length;


        const online =
            devices.filter(
                device =>
                    getState(device) ===
                    "ONLINE"
            ).length;


        const blocked =
            devices.filter(
                device =>
                    getState(device) ===
                    "BLOCKED"
            ).length;


        const traffic =
            devices.reduce(
                (
                    total,
                    device
                ) => {

                    return (
                        total +
                        (
                            Number(
                                device.bytes
                            ) || 0
                        )
                    );

                },
                0
            );


        if (deviceCount) {

            deviceCount.textContent =
                formatNumber(total);
        }


        if (onlineDevices) {

            onlineDevices.textContent =
                formatNumber(online);
        }


        if (blockedDevices) {

            blockedDevices.textContent =
                formatNumber(blocked);
        }


        if (deviceTraffic) {

            deviceTraffic.textContent =
                formatBytes(traffic);
        }
    }


    // =========================================================
    // CREATE DEVICE TILE
    // =========================================================

    function createDeviceTile(
        device,
        index
    ) {

        const hostname =
            device.hostname ||
            "Unknown Device";


        const ip =
            device.ip ||
            "Unknown";


        const mac =
            device.mac ||
            "Unknown";


        const state =
            getState(device);


        const protectedDevice =
            isProtected(device);


        const packets =
            Number(
                device.packets
            ) || 0;


        const totalBytes =
            Number(
                device.bytes
            ) || 0;


        const rxPackets =
            Number(
                device.rx_packets
            ) || 0;


        const txPackets =
            Number(
                device.tx_packets
            ) || 0;


        const rxBytes =
            Number(
                device.rx_bytes
            ) || 0;


        const txBytes =
            Number(
                device.tx_bytes
            ) || 0;


        /*
         * -----------------------------------------------------
         * TILE STATE
         * -----------------------------------------------------
         */

        let tileClass =
            "online";

        let statusClass =
            "online";

        let statusText =
            "ONLINE";


        if (state === "BLOCKED") {

            tileClass =
                "blocked";

            statusClass =
                "blocked";

            statusText =
                "BLOCKED";
        }


        if (state === "OFFLINE") {

            tileClass =
                "offline";

            statusClass =
                "offline";

            statusText =
                "OFFLINE";
        }


        if (protectedDevice) {

            tileClass =
                "infrastructure";

            statusClass =
                "infrastructure";

            statusText =
                "PROTECTED";
        }


        /*
         * -----------------------------------------------------
         * ACTION BUTTON
         * -----------------------------------------------------
         */

        let actionButton = "";


        if (protectedDevice) {

            actionButton = `
                <button
                    type="button"
                    class="device-action-btn"
                    disabled
                    title="Protected Sentinel infrastructure"
                >

                    <i
                        class="fa-solid fa-lock"
                    ></i>

                    Protected

                </button>
            `;

        }

        else if (state === "BLOCKED") {

            actionButton = `
                <button
                    type="button"
                    class="device-action-btn unblock"
                    data-action="unblock"
                    data-index="${index}"
                >

                    <i
                        class="fa-solid fa-unlock"
                    ></i>

                    Unblock Device

                </button>
            `;

        }

        else {

            actionButton = `
                <button
                    type="button"
                    class="device-action-btn block"
                    data-action="block"
                    data-index="${index}"
                >

                    <i
                        class="fa-solid fa-ban"
                    ></i>

                    Block Device

                </button>
            `;
        }


        /*
         * -----------------------------------------------------
         * SOURCE
         * -----------------------------------------------------
         */

        const source =
            device.source ===
            "raspberry_pi"

                ? "Raspberry Pi"

                : "Sentinel";


        /*
         * -----------------------------------------------------
         * TILE
         * -----------------------------------------------------
         */

        return `
            <article
                class="device-tile ${tileClass}"
            >

                <!-- DEVICE HEADER -->

                <div class="device-tile-top">

                    <div class="device-identity">

                        <div class="device-avatar">

                            <i
                                class="fa-solid ${getIcon(device)}"
                            ></i>

                        </div>


                        <div class="device-name-area">

                            <div class="device-name">

                                ${escapeHtml(
                                    hostname
                                )}

                            </div>


                            <code class="device-ip">

                                ${escapeHtml(
                                    ip
                                )}

                            </code>

                        </div>

                    </div>


                    <span
                        class="device-state ${statusClass}"
                    >

                        <span
                            class="device-state-dot"
                        ></span>

                        ${statusText}

                    </span>

                </div>


                <!-- DEVICE INFORMATION -->

                <div class="device-meta">

                    <div
                        class="device-meta-item"
                    >

                        <span
                            class="device-meta-label"
                        >
                            MAC Address
                        </span>

                        <span
                            class="device-meta-value"
                            title="${escapeHtml(mac)}"
                        >

                            ${escapeHtml(mac)}

                        </span>

                    </div>


                    <div
                        class="device-meta-item"
                    >

                        <span
                            class="device-meta-label"
                        >
                            Source
                        </span>

                        <span
                            class="device-meta-value"
                        >

                            ${source}

                        </span>

                    </div>

                </div>


                <!-- TRAFFIC -->

                <div class="device-traffic">


                    <div class="device-stat">

                        <span
                            class="device-stat-label"
                        >

                            <i
                                class="fa-solid fa-cubes"
                            ></i>

                            Packets

                        </span>

                        <div
                            class="device-stat-value"
                        >

                            ${formatNumber(
                                packets
                            )}

                        </div>

                    </div>


                    <div class="device-stat">

                        <span
                            class="device-stat-label"
                        >

                            <i
                                class="fa-solid fa-database"
                            ></i>

                            Traffic

                        </span>

                        <div
                            class="device-stat-value"
                        >

                            ${formatBytes(
                                totalBytes
                            )}

                        </div>

                    </div>


                    <div class="device-stat">

                        <span
                            class="device-stat-label"
                        >

                            <i
                                class="fa-solid fa-arrow-down"
                            ></i>

                            RX

                        </span>

                        <div
                            class="device-stat-value"
                        >

                            ${formatBytes(
                                rxBytes
                            )}

                        </div>

                    </div>


                    <div class="device-stat">

                        <span
                            class="device-stat-label"
                        >

                            <i
                                class="fa-solid fa-arrow-up"
                            ></i>

                            TX

                        </span>

                        <div
                            class="device-stat-value"
                        >

                            ${formatBytes(
                                txBytes
                            )}

                        </div>

                    </div>

                </div>


                <!-- ACTIONS -->

                <div class="device-actions">

                    <button
                        type="button"
                        class="device-action-btn"
                        data-action="details"
                        data-index="${index}"
                    >

                        <i
                            class="fa-solid fa-circle-info"
                        ></i>

                        View Details

                    </button>


                    ${actionButton}

                </div>

            </article>
        `;
    }


    // =========================================================
    // RENDER DEVICES
    // =========================================================

    function renderDevices() {

        if (!deviceTable) {
            return;
        }


        if (!devices.length) {

            deviceTable.innerHTML = `

                <div class="device-empty">

                    <i
                        class="fa-solid fa-network-wired"
                    ></i>

                    <strong>
                        No devices detected
                    </strong>

                    <span>
                        Waiting for network telemetry...
                    </span>

                </div>

            `;

            return;
        }


        deviceTable.innerHTML =
            devices
                .map(
                    (
                        device,
                        index
                    ) => {

                        return createDeviceTile(
                            device,
                            index
                        );
                    }
                )
                .join("");


        bindDeviceButtons();
    }


    // =========================================================
    // BIND DEVICE BUTTONS
    // =========================================================

    function bindDeviceButtons() {

        document
            .querySelectorAll(
                ".device-action-btn"
            )
            .forEach(button => {

                button.addEventListener(
                    "click",
                    async () => {

                        const action =
                            button.dataset.action;


                        const index =
                            Number(
                                button.dataset.index
                            );


                        const device =
                            devices[index];


                        if (!device) {
                            return;
                        }


                        if (
                            action ===
                            "details"
                        ) {

                            showDetails(
                                device
                            );

                            return;
                        }


                        if (
                            action ===
                            "block"
                        ) {

                            await changeFirewallState(
                                device,
                                "block",
                                button
                            );

                            return;
                        }


                        if (
                            action ===
                            "unblock"
                        ) {

                            await changeFirewallState(
                                device,
                                "unblock",
                                button
                            );
                        }

                    }
                );

            });
    }


    // =========================================================
    // BLOCK / UNBLOCK
    // =========================================================

    async function changeFirewallState(
        device,
        action,
        button
    ) {

        const ip =
            String(
                device.ip || ""
            );


        const hostname =
            device.hostname ||
            "Unknown Device";


        if (!ip) {

            showError(
                "This device has no valid IP address."
            );

            return;
        }


        if (
            PROTECTED_IPS.has(ip)
        ) {

            showError(
                "Protected Sentinel infrastructure cannot be blocked from the Devices page."
            );

            return;
        }


        const verb =
            action === "block"
                ? "block"
                : "unblock";


        const confirmed =
            window.confirm(
                `${verb === "block"
                    ? "Block"
                    : "Unblock"
                } ${hostname} (${ip})?`
            );


        if (!confirmed) {
            return;
        }


        const originalHTML =
            button.innerHTML;


        button.disabled =
            true;


        button.innerHTML = `
            <i
                class="fa-solid fa-spinner fa-spin"
            ></i>

            ${
                action === "block"
                    ? "Blocking..."
                    : "Unblocking..."
            }
        `;


        try {

            const endpoint =
                action === "block"

                    ? "/api/firewall/block-ip"

                    : "/api/firewall/allow-ip";


            const result =
                await request(
                    endpoint,
                    {
                        method: "POST",

                        headers: {
                            "Content-Type":
                                "application/json"
                        },

                        body:
                            JSON.stringify({
                                ip: ip
                            })
                    }
                );


            if (
                result?.success !== true
            ) {

                throw new Error(
                    result?.message ||
                    `Unable to ${verb} device.`
                );
            }


            /*
             * Immediately refresh firewall state
             * and device tiles.
             */

            await loadDevices();


        }

        catch (error) {

            console.error(
                "[Sentinel Devices]",
                error
            );


            showError(
                error.message ||
                `Unable to ${verb} device.`
            );


            button.disabled =
                false;

            button.innerHTML =
                originalHTML;
        }
    }


    // =========================================================
    // DETAILS MODAL
    // =========================================================

    function showDetails(
        device
    ) {

        if (
            !modal ||
            !modalContent
        ) {
            return;
        }


        const hostname =
            device.hostname ||
            "Unknown Device";


        const ip =
            device.ip ||
            "Unknown";


        const mac =
            device.mac ||
            "Unknown";


        const state =
            getState(device);


        const packets =
            Number(
                device.packets
            ) || 0;


        const totalBytes =
            Number(
                device.bytes
            ) || 0;


        const rxPackets =
            Number(
                device.rx_packets
            ) || 0;


        const txPackets =
            Number(
                device.tx_packets
            ) || 0;


        const rxBytes =
            Number(
                device.rx_bytes
            ) || 0;


        const txBytes =
            Number(
                device.tx_bytes
            ) || 0;


        const connected =
            Number(
                device.connected_seconds
            ) || 0;


        const source =
            device.source ===
            "raspberry_pi"

                ? "Raspberry Pi"

                : "Sentinel";


        modalContent.innerHTML = `

            <div class="device-identity">

                <div class="device-avatar">

                    <i
                        class="fa-solid ${getIcon(device)}"
                    ></i>

                </div>


                <div>

                    <h3>
                        ${escapeHtml(
                            hostname
                        )}
                    </h3>

                    <div
                        class="modal-device-ip"
                    >

                        ${escapeHtml(ip)}

                    </div>

                </div>

            </div>


            <div class="modal-detail-grid">


                <div class="modal-detail">

                    <span>
                        Status
                    </span>

                    <strong>
                        ${state}
                    </strong>

                </div>


                <div class="modal-detail">

                    <span>
                        Source
                    </span>

                    <strong>
                        ${source}
                    </strong>

                </div>


                <div class="modal-detail">

                    <span>
                        MAC Address
                    </span>

                    <strong>
                        ${escapeHtml(mac)}
                    </strong>

                </div>


                <div class="modal-detail">

                    <span>
                        Connected
                    </span>

                    <strong>
                        ${formatTime(
                            connected
                        )}
                    </strong>

                </div>


                <div class="modal-detail">

                    <span>
                        Total Packets
                    </span>

                    <strong>
                        ${formatNumber(
                            packets
                        )}
                    </strong>

                </div>


                <div class="modal-detail">

                    <span>
                        Total Traffic
                    </span>

                    <strong>
                        ${formatBytes(
                            totalBytes
                        )}
                    </strong>

                </div>


                <div class="modal-detail">

                    <span>
                        RX Packets
                    </span>

                    <strong>
                        ${formatNumber(
                            rxPackets
                        )}
                    </strong>

                </div>


                <div class="modal-detail">

                    <span>
                        TX Packets
                    </span>

                    <strong>
                        ${formatNumber(
                            txPackets
                        )}
                    </strong>

                </div>


                <div class="modal-detail">

                    <span>
                        RX Traffic
                    </span>

                    <strong>
                        ${formatBytes(
                            rxBytes
                        )}
                    </strong>

                </div>


                <div class="modal-detail">

                    <span>
                        TX Traffic
                    </span>

                    <strong>
                        ${formatBytes(
                            txBytes
                        )}
                    </strong>

                </div>

            </div>

        `;


        modal.style.display =
            "block";
    }


    // =========================================================
    // CLOSE MODAL
    // =========================================================

    function closeDetails() {

        if (modal) {

            modal.style.display =
                "none";
        }
    }


    if (closeModal) {

        closeModal.addEventListener(
            "click",
            closeDetails
        );
    }


    if (modal) {

        const backdrop =
            modal.querySelector(
                ".device-modal-backdrop"
            );


        if (backdrop) {

            backdrop.addEventListener(
                "click",
                closeDetails
            );
        }
    }


    document.addEventListener(
        "keydown",
        event => {

            if (
                event.key ===
                "Escape"
            ) {

                closeDetails();
            }

        }
    );


    // =========================================================
    // ERROR HANDLING
    // =========================================================

    function showError(
        message
    ) {

        if (!errorBox) {
            return;
        }


        errorBox.textContent =
            message;


        errorBox.style.display =
            "block";
    }


    function clearError() {

        if (!errorBox) {
            return;
        }


        errorBox.textContent =
            "";


        errorBox.style.display =
            "none";
    }


    // =========================================================
    // TIMESTAMP
    // =========================================================

    function updateTimestamp() {

        if (!lastUpdated) {
            return;
        }


        lastUpdated.textContent =
            `Updated ${new Date().toLocaleTimeString()}`;
    }


    // =========================================================
    // MAIN LOAD
    // =========================================================

    async function loadDevices() {

        /*
         * Prevent overlapping requests.
         *
         * Important because refresh interval
         * is only 2 seconds.
         */

        if (loading) {
            return;
        }


        loading = true;


        try {

            clearError();


            /*
             * Device data is the important request.
             *
             * Firewall data is secondary.
             *
             * We therefore don't allow a firewall
             * API problem to destroy the Devices page.
             */

            const [
                deviceResult,
                firewallResult
            ] = await Promise.allSettled([

                loadDeviceData(),

                loadFirewallData()

            ]);


            /*
             * DEVICE DATA
             */

            if (
                deviceResult.status ===
                "rejected"
            ) {

                throw deviceResult.reason;
            }


            devices =
                deviceResult.value;


            /*
             * FIREWALL DATA
             */

            if (
                firewallResult.status ===
                "rejected"
            ) {

                console.warn(
                    "[Sentinel Devices] Firewall status unavailable:",
                    firewallResult.reason
                );

                /*
                 * Keep previous blocked state
                 * instead of destroying it.
                 */
            }


            /*
             * UPDATE UI
             */

            updateSummary();

            renderDevices();

            updateTimestamp();


            console.log(
                "[Sentinel Devices]",
                devices
            );

        }

        catch (error) {

            console.error(
                "[Sentinel Devices]",
                error
            );


            showError(
                error?.message ||
                "Unable to load device information."
            );


            /*
             * Only show the full empty/error
             * state when there is no data.
             */

            if (
                devices.length === 0 &&
                deviceTable
            ) {

                deviceTable.innerHTML = `

                    <div
                        class="device-empty"
                    >

                        <i
                            class="fa-solid fa-triangle-exclamation"
                        ></i>

                        <strong>
                            Unable to load devices
                        </strong>

                        <span>
                            Check Sentinel and Raspberry Pi telemetry.
                        </span>

                    </div>

                `;
            }

        }

        finally {

            loading =
                false;
        }
    }


    // =========================================================
    // MANUAL REFRESH
    // =========================================================

    if (refreshButton) {

        refreshButton.addEventListener(
            "click",
            async () => {

                const icon =
                    refreshButton.querySelector(
                        "i"
                    );


                if (icon) {

                    icon.classList.add(
                        "fa-spin"
                    );
                }


                await loadDevices();


                if (icon) {

                    icon.classList.remove(
                        "fa-spin"
                    );
                }

            }
        );
    }


    // =========================================================
    // INITIAL LOAD
    // =========================================================

    loadDevices();


    // =========================================================
    // AUTOMATIC REFRESH
    // =========================================================

    setInterval(
        loadDevices,
        REFRESH_INTERVAL
    );

});