from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    session
)

from backend.system import SystemMonitor

from backend.auth import (
    verify_login,
    login_required,
    change_password
)

from backend.logs import logger


main = Blueprint(
    "main",
    __name__
)


# ==========================================================
# LOGIN
# ==========================================================

@main.route(
    "/login",
    methods=["GET", "POST"]
)
def login():

    if session.get("admin_logged_in"):

        return redirect(
            url_for("main.dashboard")
        )


    if request.method == "POST":

        username = request.form.get(
            "username",
            ""
        ).strip()


        password = request.form.get(
            "password",
            ""
        )


        if verify_login(
            username,
            password
        ):

            session[
                "admin_logged_in"
            ] = True


            session[
                "admin_username"
            ] = username


            next_page = request.args.get(
                "next"
            )


            if (
                next_page
                and next_page.startswith("/")
            ):

                return redirect(
                    next_page
                )


            return redirect(
                url_for("main.dashboard")
            )


        return render_template(
            "login.html",
            error=
                "Invalid username or password"
        )


    return render_template(
        "login.html"
    )


# ==========================================================
# CSRF TOKEN
# ==========================================================

@main.route(
    "/api/csrf-token"
)
@login_required
def csrf_token():

    return {

        "success": True,

        "csrf_token":
            session.get("csrf_token")

    }


# ==========================================================
# LOGOUT
# ==========================================================

@main.route("/logout")
def logout():

    session.clear()

    return redirect(
        url_for("main.login")
    )


# ==========================================================
# CHANGE ADMIN PASSWORD
# ==========================================================

@main.route(
    "/api/change-password",
    methods=["POST"]
)
@login_required
def api_change_password():

    data = request.get_json(
        silent=True
    ) or {}


    current_password = data.get(
        "current_password",
        ""
    )


    new_password = data.get(
        "new_password",
        ""
    )


    # ------------------------------------------------------
    # Check current password
    # ------------------------------------------------------

    if not current_password:

        return {

            "success": False,

            "message":
                "Current password is required."

        }, 400


    # ------------------------------------------------------
    # Check new password
    # ------------------------------------------------------

    if not new_password:

        return {

            "success": False,

            "message":
                "New password is required."

        }, 400


    # ------------------------------------------------------
    # Get logged-in username
    # ------------------------------------------------------

    username = session.get(
        "admin_username"
    )


    if not username:

        return {

            "success": False,

            "message":
                "Administrator session not found."

        }, 401


    # ------------------------------------------------------
    # Change password
    # ------------------------------------------------------

    result = change_password(
        username,
        current_password,
        new_password
    )


    # ------------------------------------------------------
    # Password change failed
    # ------------------------------------------------------

    if not result.get("success"):

        return {

            "success": False,

            "message":
                result.get(
                    "message",
                    "Unable to change password."
                )

        }, 400


    # ------------------------------------------------------
    # Password changed successfully
    # ------------------------------------------------------

    return {

        "success": True,

        "message":
            "Password changed successfully."

    }, 200


# ==========================================================
# DASHBOARD
# ==========================================================

@main.route("/")
@login_required
def dashboard():

    return render_template(

        "dashboard.html",

        page="dashboard",

        system=
            SystemMonitor.get_system_info()

    )


# ==========================================================
# DEVICES
# ==========================================================

@main.route("/devices")
@login_required
def devices():

    return render_template(

        "devices.html",

        page="devices",

        system=
            SystemMonitor.get_system_info()

    )


# ==========================================================
# FIREWALL
# ==========================================================

@main.route("/firewall")
@login_required
def firewall_page():

    return render_template(

        "firewall.html",

        page="firewall",

        system=
            SystemMonitor.get_system_info()

    )


# ==========================================================
# MONITORING
# ==========================================================

@main.route("/monitoring")
@login_required
def monitoring():

    return render_template(

        "monitoring.html",

        page="monitoring",

        system=
            SystemMonitor.get_system_info()

    )


# ==========================================================
# LOGS PAGE
# ==========================================================

@main.route("/logs")
@login_required
def logs():

    return render_template(

        "logs.html",

        page="logs",

        system=
            SystemMonitor.get_system_info()

    )


# ==========================================================
# CLEAR LOGS
# ==========================================================

@main.route(
    "/api/logs/clear",
    methods=["POST"]
)
@login_required
def clear_logs():

    result = logger.clear()


    if result.get("success"):

        logger.info(
            "System logs were cleared by the administrator."
        )


    return result


# ==========================================================
# SETTINGS
# ==========================================================

@main.route("/settings")
@login_required
def settings():

    return render_template(

        "settings.html",

        page="settings",

        system=
            SystemMonitor.get_system_info()

    )


# ==========================================================
# SECURITY INTELLIGENCE
# ==========================================================

@main.route(
    "/security-intelligence"
)
@login_required
def security_intelligence():

    return render_template(

        "security_intelligence.html",

        page="security_intelligence",

        system=
            SystemMonitor.get_system_info()

    )