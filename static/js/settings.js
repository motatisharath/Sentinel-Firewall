"use strict";

/* ==========================================================
   Sentinel Firewall
   Settings Controller
   Dark Theme Only
========================================================== */


let settings = {};

let system = {};

let firewall = {};


const REFRESH_INTERVAL = 5000;


/* ==========================================================
                    LOAD EVERYTHING
========================================================== */

async function loadPage() {

    await Promise.allSettled([

        loadSettings(),

        loadSystem(),

        loadFirewall()

    ]);

}


/* ==========================================================
                    LOAD SETTINGS
========================================================== */

async function loadSettings() {

    try {

        const response =
            await fetch("/api/settings");

        if (!response.ok) {

            throw new Error(
                "Settings API returned " +
                response.status
            );

        }

        const data =
            await response.json();

        settings =
            data.settings || {};

        populateSettings();

    }

    catch (error) {

        console.error(
            "Settings load error:",
            error
        );

    }

}


/* ==========================================================
                     LOAD SYSTEM
========================================================== */

async function loadSystem() {

    try {

        const response =
            await fetch("/api/system");

        if (!response.ok) {

            throw new Error(
                "System API returned " +
                response.status
            );

        }

        system =
            await response.json();

        updateSystem();

    }

    catch (error) {

        console.error(
            "System load error:",
            error
        );

    }

}


/* ==========================================================
                    LOAD FIREWALL
========================================================== */

async function loadFirewall() {

    try {

        const response =
            await fetch("/api/firewall");

        if (!response.ok) {

            throw new Error(
                "Firewall API returned " +
                response.status
            );

        }

        firewall =
            await response.json();

        updateFirewall();

    }

    catch (error) {

        console.error(
            "Firewall load error:",
            error
        );

    }

}


/* ==========================================================
                  POPULATE SETTINGS
========================================================== */

function populateSettings() {

    setCheckbox(
        "autoRefresh",
        settings.auto_refresh ?? true
    );


    setCheckbox(
        "logRefresh",
        settings.log_refresh ?? true
    );


    setCheckbox(
        "firewallEnabled",
        settings.firewall_enabled ?? true
    );


    setSelect(
        "refreshInterval",
        settings.refresh_interval ?? 2
    );


    setSelect(
        "maxLogs",
        settings.max_logs ?? 100
    );

}


/* ==========================================================
                     UPDATE SYSTEM
========================================================== */

function updateSystem() {

    setText(
        "settingsHostname",
        system.hostname ?? "Unknown"
    );


    setText(
        "settingsOS",
        system.os ?? "Unknown"
    );


    setText(
        "settingsUptime",
        system.uptime ?? "Unknown"
    );


    setText(
        "networkHostname",
        system.hostname ?? "Unknown"
    );


    setText(
        "internetStatus",
        system.internet ?? "Unknown"
    );


    const interfaces =
        Array.isArray(system.interfaces)
            ? system.interfaces
            : [];


    setText(
        "interfaceCount",
        interfaces.length
    );


    setText(
        "cpuUsage",
        formatPercent(system.cpu)
    );


    setText(
        "ramUsage",
        formatPercent(system.ram)
    );


    setText(
        "diskUsage",
        formatPercent(system.disk)
    );


    setText(
        "uptime",
        system.uptime ?? "Unknown"
    );


    setText(
        "pythonVersion",
        system.python_version ?? "Unknown"
    );


    setText(
        "flaskVersion",
        system.flask_version ?? "Unknown"
    );

}


/* ==========================================================
                    UPDATE FIREWALL
========================================================== */

function updateFirewall() {
    setText(
        "firewallStatus",
        firewall.running ? "Running" : "Stopped"
    );

    setText(
        "firewallEngine",
        firewall.engine ?? "nftables"
    );

    setText(
        "firewallRules",
        firewall.sentinel_rule_count ?? 0
    );
}


/* ==========================================================
                       SAVE SETTINGS
========================================================== */

async function saveSettings() {

    const payload = {

        auto_refresh:
            document.getElementById(
                "autoRefresh"
            )?.checked ?? true,


        refresh_interval:
            parseInt(
                document.getElementById(
                    "refreshInterval"
                )?.value ?? 2
            ),


        log_refresh:
            document.getElementById(
                "logRefresh"
            )?.checked ?? true,


        firewall_enabled:
            document.getElementById(
                "firewallEnabled"
            )?.checked ?? true,


        max_logs:
            parseInt(
                document.getElementById(
                    "maxLogs"
                )?.value ?? 100
            )

    };


    try {

        const response =
            await fetch(
                "/api/settings",
                {

                    method: "POST",

                    headers: {

                        "Content-Type":
                            "application/json"

                    },

                    body:
                        JSON.stringify(payload)

                }
            );


        const data =
            await response.json();


        if (data.success) {

            settings =
                data.settings || payload;


            showMessage(
                "Settings saved successfully.",
                "success"
            );

        }

        else {

            showMessage(
                "Unable to save settings.",
                "error"
            );

        }

    }

    catch (error) {

        console.error(
            "Save settings error:",
            error
        );


        showMessage(
            "Error saving settings.",
            "error"
        );

    }

}


/* ==========================================================
                  RESTORE DEFAULTS
========================================================== */

async function restoreDefaults() {

    const confirmed =
        confirm(
            "Restore all settings to default?"
        );


    if (!confirmed) {

        return;

    }


    const defaults = {

        auto_refresh: true,

        refresh_interval: 2,

        log_refresh: true,

        firewall_enabled: true,

        max_logs: 100

    };


    try {

        const response =
            await fetch(
                "/api/settings",
                {

                    method: "POST",

                    headers: {

                        "Content-Type":
                            "application/json"

                    },

                    body:
                        JSON.stringify(defaults)

                }
            );


        const data =
            await response.json();


        if (data.success) {

            settings =
                data.settings || defaults;

            populateSettings();


            showMessage(
                "Settings restored to defaults.",
                "success"
            );

        }

        else {

            showMessage(
                "Unable to restore defaults.",
                "error"
            );

        }

    }

    catch (error) {

        console.error(
            "Restore settings error:",
            error
        );


        showMessage(
            "Error restoring settings.",
            "error"
        );

    }

}


/* ==========================================================
                       HELPERS
========================================================== */

function setText(id, value) {
    const elements = document.querySelectorAll(
        `[id="${id}"]`
    );

    const displayValue =
        value !== undefined &&
        value !== null &&
        value !== ""
            ? value
            : "Unknown";

    elements.forEach((element) => {
        element.textContent = displayValue;
    });
}

function setCheckbox(id, value) {

    const element =
        document.getElementById(id);


    if (element) {

        element.checked =
            Boolean(value);

    }

}


function setSelect(id, value) {

    const element =
        document.getElementById(id);


    if (element) {

        element.value =
            String(value);

    }

}


function formatPercent(value) {

    if (
        value === undefined ||
        value === null ||
        value === ""
    ) {

        return "Unknown";

    }


    return value + "%";

}


/* ==========================================================
                     USER MESSAGE
========================================================== */

function showMessage(message, type) {

    if (type === "success") {

        alert(message);

        return;

    }


    alert(message);

}

/* ==========================================================
                  PASSWORD SECURITY
========================================================== */

function initPasswordSecurity() {

    /* -----------------------------------------------
       Show / Hide Password
    ----------------------------------------------- */

    const toggleButtons =
        document.querySelectorAll(".password-toggle");


    toggleButtons.forEach(function (button) {

        button.addEventListener("click", function () {

            const targetId =
                button.dataset.target;

            const input =
                document.getElementById(targetId);

            if (!input) {
                return;
            }


            if (input.type === "password") {

                input.type = "text";

                button.innerHTML =
                    '<i class="fa-solid fa-eye-slash"></i>';

                button.setAttribute(
                    "aria-label",
                    "Hide password"
                );

            }

            else {

                input.type = "password";

                button.innerHTML =
                    '<i class="fa-solid fa-eye"></i>';

                button.setAttribute(
                    "aria-label",
                    "Show password"
                );

            }

        });

    });


    /* -----------------------------------------------
       Password Requirements
    ----------------------------------------------- */

    const newPassword =
        document.getElementById("newPassword");


    if (newPassword) {

        newPassword.addEventListener(
            "input",
            function () {

                const password =
                    newPassword.value;


                updatePasswordRequirement(
                    "passwordLength",
                    password.length >= 8
                );


                updatePasswordRequirement(
                    "passwordUpper",
                    /[A-Z]/.test(password)
                );


                updatePasswordRequirement(
                    "passwordNumber",
                    /[0-9]/.test(password)
                );

            }
        );

    }


    /* -----------------------------------------------
       Change Password Button
    ----------------------------------------------- */

    const changeButton =
        document.getElementById(
            "changePasswordBtn"
        );


    if (changeButton) {

        changeButton.addEventListener(
            "click",
            changePassword
        );

    }

}


/* ==========================================================
              PASSWORD REQUIREMENT UI
========================================================== */

function updatePasswordRequirement(
    id,
    valid
) {

    const element =
        document.getElementById(id);


    if (!element) {
        return;
    }


    if (valid) {

        element.classList.add(
            "requirement-valid"
        );

        element.querySelector("i")
            ?.classList.remove(
                "fa-circle"
            );

        element.querySelector("i")
            ?.classList.add(
                "fa-circle-check"
            );

    }

    else {

        element.classList.remove(
            "requirement-valid"
        );

        element.querySelector("i")
            ?.classList.remove(
                "fa-circle-check"
            );

        element.querySelector("i")
            ?.classList.add(
                "fa-circle"
            );

    }

}


/* ==========================================================
                    CHANGE PASSWORD
========================================================== */

async function changePassword() {

    const currentPassword =
        document.getElementById(
            "currentPassword"
        )?.value.trim();


    const newPassword =
        document.getElementById(
            "newPassword"
        )?.value;


    const confirmPassword =
        document.getElementById(
            "confirmPassword"
        )?.value;


    const message =
        document.getElementById(
            "passwordResetMessage"
        );


    /* -----------------------------------------------
       Basic validation
    ----------------------------------------------- */

    if (!currentPassword) {

        showPasswordMessage(
            "Please enter your current password.",
            "error"
        );

        return;
    }


    if (!newPassword) {

        showPasswordMessage(
            "Please enter a new password.",
            "error"
        );

        return;
    }


    if (newPassword.length < 8) {

        showPasswordMessage(
            "New password must contain at least 8 characters.",
            "error"
        );

        return;
    }


    if (!/[A-Z]/.test(newPassword)) {

        showPasswordMessage(
            "New password must contain at least one uppercase letter.",
            "error"
        );

        return;
    }


    if (!/[0-9]/.test(newPassword)) {

        showPasswordMessage(
            "New password must contain at least one number.",
            "error"
        );

        return;
    }


    if (newPassword !== confirmPassword) {

        showPasswordMessage(
            "New passwords do not match.",
            "error"
        );

        return;
    }


    if (currentPassword === newPassword) {

        showPasswordMessage(
            "New password must be different from the current password.",
            "error"
        );

        return;
    }


    /* -----------------------------------------------
       Disable button while processing
    ----------------------------------------------- */

    const button =
        document.getElementById(
            "changePasswordBtn"
        );


    if (button) {

        button.disabled = true;

        button.innerHTML =
            '<i class="fa-solid fa-spinner fa-spin"></i> Changing...';

    }


    try {

        /*
           Backend endpoint will be connected here
           after we verify the existing authentication
           system.
        */

        const response =
            await fetch(
                "/api/auth/change-password",
                {

                    method: "POST",

                    headers: {
                        "Content-Type":
                            "application/json"
                    },

                    body: JSON.stringify({
                        current_password: currentPassword,
                        new_password: newPassword,
                        confirm_password: confirmPassword
                    })

                }
            );


        const data =
            await response.json();


        if (response.ok && data.success) {

            showPasswordMessage(
                "Password changed successfully.",
                "success"
            );


            document.getElementById(
                "currentPassword"
            ).value = "";


            document.getElementById(
                "newPassword"
            ).value = "";


            document.getElementById(
                "confirmPassword"
            ).value = "";


            updatePasswordRequirement(
                "passwordLength",
                false
            );


            updatePasswordRequirement(
                "passwordUpper",
                false
            );


            updatePasswordRequirement(
                "passwordNumber",
                false
            );

        }

        else {

            showPasswordMessage(
                data.message ||
                "Unable to change password.",
                "error"
            );

        }

    }

    catch (error) {

        console.error(
            "Password change error:",
            error
        );


        showPasswordMessage(
            "Unable to connect to the server.",
            "error"
        );

    }

    finally {

        if (button) {

            button.disabled = false;

            button.innerHTML =
                '<i class="fa-solid fa-key"></i> Change Password';

        }

    }

}


/* ==========================================================
                  PASSWORD MESSAGE
========================================================== */

function showPasswordMessage(
    message,
    type
) {

    const element =
        document.getElementById(
            "passwordResetMessage"
        );


    if (!element) {

        alert(message);

        return;

    }


    element.textContent =
        message;


    element.className =
        "password-reset-message " +
        type;


    element.style.display =
        "block";

}

/* ==========================================================
                    EVENT HANDLERS
========================================================== */

document.addEventListener(
    "DOMContentLoaded",
    function () {


        /* Initial load */

        loadPage();

        initPasswordSecurity();


        /* Save button */

        const saveButton =
            document.getElementById(
                "saveSettings"
            );


        if (saveButton) {

            saveButton.addEventListener(
                "click",
                saveSettings
            );

        }


        /* Second save button */

        const saveButton2 =
            document.getElementById(
                "saveSettingsBtn"
            );


        if (saveButton2) {

            saveButton2.addEventListener(
                "click",
                saveSettings
            );

        }


        /* Restore defaults */

        const resetButton =
            document.getElementById(
                "resetSettings"
            );


        if (resetButton) {

            resetButton.addEventListener(
                "click",
                restoreDefaults
            );

        }


        /* Automatic system refresh */

        setInterval(
            function () {

                loadSystem();

                loadFirewall();

            },
            REFRESH_INTERVAL
        );

    }
);