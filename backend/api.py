"""
Sentinel Firewall
REST API
"""

from datetime import datetime
import ipaddress
import json
import urllib.request
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError
import socket
import sys

from importlib.metadata import version as package_version

from flask import Blueprint, jsonify, request, session


from backend.settings import settings_manager
from backend.system import SystemMonitor
from backend.network import network_monitor
from backend.devices import device_scanner
from backend.firewall import firewall
from backend.logs import logger
from backend.monitor import monitor
from backend.security_events import security_events
from backend.security_intelligence import security_intelligence
from backend.auth import change_password


api = Blueprint("api", __name__)


# ==========================================
# Raspberry Pi Client Firewall
# ==========================================

PI_FIREWALL_URL = "http://10.50.0.58:8765"


def pi_client_action(endpoint, ip):
    """
    Send a client block/unblock request to
    the Raspberry Pi firewall controller.
    """

    url = f"{PI_FIREWALL_URL}{endpoint}"

    payload = json.dumps({
        "ip": ip
    }).encode("utf-8")

    request_object = Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json"
        },
        method="POST"
    )

    try:

        with urlopen(
            request_object,
            timeout=5
        ) as response:

            response_data = response.read()

            return json.loads(
                response_data.decode("utf-8")
            )

    except HTTPError as error:

        return {
            "success": False,
            "message": (
                f"Raspberry Pi returned HTTP "
                f"{error.code}"
            )
        }

    except URLError as error:

        return {
            "success": False,
            "message": (
                f"Cannot reach Raspberry Pi: "
                f"{error.reason}"
            )
        }

    except Exception as error:

        return {
            "success": False,
            "message": (
                f"Raspberry Pi communication error: "
                f"{error}"
            )
        }

    
@api.before_request
def require_admin_auth():
    if not session.get("admin_logged_in"):
        return jsonify({
            "success": False,
            "message": "Authentication required."
        }), 401


# ==========================================
# System API
# ==========================================

@api.route("/api/system")
def api_system():

    system_info = SystemMonitor.get_system_info()

    try:

        socket.create_connection(
            ("1.1.1.1", 53),
            timeout=2
        )

        system_info["internet"] = "Online"

    except OSError:

        system_info["internet"] = "Offline"

    try:

        flask_version = package_version("Flask")

    except Exception:

        flask_version = "Unknown"


    system_info["python_version"] = (
        sys.version.split()[0]
    )

    system_info["flask_version"] = (
        flask_version
    )


    return jsonify(system_info)


# ==========================================
# Network API
# ==========================================

@api.route("/api/network")
def api_network():

    return jsonify(
        network_monitor.get_summary()
    )


# ==========================================
# Devices API
# ==========================================

@api.route("/api/devices")
def api_devices():

    return jsonify(
        device_scanner.get_summary()
    )


# ==========================================
# Firewall API
# ==========================================

@api.route("/api/firewall")
def api_firewall():

    return jsonify(
        firewall.get_summary()
    )


# ==========================================
# Firewall Control API
# ==========================================

@api.route("/api/firewall/enable", methods=["POST"])
def api_firewall_enable():

    result = firewall.initialize()

    if result.get("success"):

        logger.firewall(
            "Firewall enabled."
        )

    return jsonify(result)


@api.route("/api/firewall/disable", methods=["POST"])
def api_firewall_disable():

    result = firewall.disable()

    if result.get("success"):

        logger.firewall(
            "Firewall disabled."
        )

    return jsonify(result)


@api.route("/api/firewall/restart", methods=["POST"])
def api_firewall_restart():

    result = firewall.restart()

    if result.get("success"):

        logger.firewall(
            "Firewall restarted."
        )

    return jsonify(result)


@api.route("/api/firewall/reset", methods=["POST"])
def api_firewall_reset():

    result = firewall.reset()

    if result.get("success"):

        logger.firewall(
            "Firewall rules reset."
        )

    return jsonify(result)


# ==========================================
# IP Firewall API
# ==========================================

@api.route("/api/firewall/block-ip", methods=["POST"])
def api_firewall_block_ip():

    data = request.get_json()

    if not data:

        return jsonify({
            "success": False,
            "message": "No data received."
        }), 400

    ip = str(
        data.get("ip", "")
    ).strip()

    if not ip:

        return jsonify({
            "success": False,
            "message": "IP address is required."
        }), 400

    try:

        ipaddress.ip_address(ip)

    except ValueError:

        return jsonify({
            "success": False,
            "message": f"Invalid IP address: {ip}"
        }), 400

        # ------------------------------------------
    # Block on Sentinel firewall
    # ------------------------------------------

    sentinel_result = firewall.block_ip(ip)

    if not sentinel_result.get("success"):

        return jsonify(
            sentinel_result
        )


    # ------------------------------------------
    # Block on Raspberry Pi
    # ------------------------------------------

    pi_result = pi_client_action(
        "/block-client",
        ip
    )


    # ------------------------------------------
    # Roll back Sentinel if Pi failed
    # ------------------------------------------

    if not pi_result.get("success"):

        firewall.allow_ip(ip)

        return jsonify({
            "success": False,
            "message": (
                "Sentinel blocked the IP, "
                "but Raspberry Pi blocking failed. "
                "Sentinel rule was rolled back."
            ),
            "sentinel": sentinel_result,
            "raspberry_pi": pi_result
        }), 502


    # ------------------------------------------
    # Log combined action
    # ------------------------------------------

    logger.firewall(
        f"Device blocked on Sentinel + Raspberry Pi: {ip}"
    )


    return jsonify({
        "success": True,
        "message": (
            f"{ip} blocked successfully "
            "on Sentinel and Raspberry Pi."
        ),
        "ip": ip,
        "sentinel": sentinel_result,
        "raspberry_pi": pi_result
    })


@api.route("/api/firewall/allow-ip", methods=["POST"])
def api_firewall_allow_ip():

    data = request.get_json()

    if not data:

        return jsonify({
            "success": False,
            "message": "No data received."
        }), 400

    ip = str(
        data.get("ip", "")
    ).strip()

    if not ip:

        return jsonify({
            "success": False,
            "message": "IP address is required."
        }), 400

    try:

        ipaddress.ip_address(ip)

    except ValueError:

        return jsonify({
            "success": False,
            "message": f"Invalid IP address: {ip}"
        }), 400

        # ------------------------------------------
    # Unblock Raspberry Pi first
    # ------------------------------------------

    pi_result = pi_client_action(
        "/unblock-client",
        ip
    )


    if not pi_result.get("success"):

        return jsonify({
            "success": False,
            "message": (
                "Raspberry Pi could not unblock "
                "the device."
            ),
            "raspberry_pi": pi_result
        }), 502


    # ------------------------------------------
    # Unblock Sentinel firewall
    # ------------------------------------------

    sentinel_result = firewall.allow_ip(ip)


    if not sentinel_result.get("success"):

        return jsonify({
            "success": False,
            "message": (
                "Raspberry Pi was unblocked, "
                "but Sentinel firewall could not "
                "remove its rule."
            ),
            "sentinel": sentinel_result,
            "raspberry_pi": pi_result
        }), 500


    # ------------------------------------------
    # Log combined action
    # ------------------------------------------

    logger.firewall(
        f"Device unblocked on Sentinel + Raspberry Pi: {ip}"
    )


    return jsonify({
        "success": True,
        "message": (
            f"{ip} unblocked successfully "
            "on Sentinel and Raspberry Pi."
        ),
        "ip": ip,
        "sentinel": sentinel_result,
        "raspberry_pi": pi_result
    })


# ==========================================
# Port Firewall API
# ==========================================

@api.route("/api/firewall/block-port", methods=["POST"])
def api_firewall_block_port():

    data = request.get_json()

    if not data:

        return jsonify({
            "success": False,
            "message": "No data received."
        }), 400

    port = data.get("port")

    if port is None:

        return jsonify({
            "success": False,
            "message": "Port is required."
        }), 400

    result = firewall.block_port(port)

    if result.get("success"):

        logger.firewall(
            f"Port blocked: {port}"
        )

    return jsonify(result)


@api.route("/api/firewall/allow-port", methods=["POST"])
def api_firewall_allow_port():

    data = request.get_json()

    if not data:

        return jsonify({
            "success": False,
            "message": "No data received."
        }), 400

    port = data.get("port")

    if port is None:

        return jsonify({
            "success": False,
            "message": "Port is required."
        }), 400

    result = firewall.allow_port(port)

    if result.get("success"):

        logger.firewall(
            f"Port unblocked: {port}"
        )

    return jsonify(result)


# ==========================================
# Domain Firewall API
# ==========================================

@api.route("/api/firewall/block-domain", methods=["POST"])
def api_block_domain():

    data = request.get_json()

    if not data:

        return jsonify({

            "success": False,

            "message": "No data received."

        }), 400

    domain = (
        data.get("domain", "")
        .strip()
        .lower()
    )

    if not domain:

        return jsonify({

            "success": False,

            "message": "Domain name is required."

        }), 400

    result = firewall.block_domain(domain)

    if result.get("success"):

        logger.firewall(
            f"Domain blocked: {domain}"
        )

    return jsonify(result)


@api.route("/api/firewall/allow-domain", methods=["POST"])
def api_allow_domain():

    data = request.get_json()

    if not data:

        return jsonify({

            "success": False,

            "message": "No data received."

        }), 400

    domain = (
        data.get("domain", "")
        .strip()
        .lower()
    )

    if not domain:

        return jsonify({

            "success": False,

            "message": "Domain name is required."

        }), 400

    result = firewall.allow_domain(domain)

    if result.get("success"):

        logger.firewall(
            f"Domain unblocked: {domain}"
        )

    return jsonify(result)


# ==========================================
# Logs API
# ==========================================

@api.route("/api/logs")
def api_logs():

    statistics = logger.statistics()

    entries = logger.get_logs(100)

    return jsonify({

        "statistics": statistics,

        "entries": entries

    })


# ==========================================
# Settings API
# ==========================================

@api.route("/api/settings", methods=["GET"])
def api_get_settings():

    return jsonify({

        "success": True,

        "settings": settings_manager.get()

    })


@api.route("/api/settings", methods=["POST"])
def api_save_settings():

    data = request.get_json()

    if not data:

        return jsonify({

            "success": False,

            "message": "No data received."

        }), 400

    settings_manager.update(data)

    return jsonify({

        "success": True,

        "message": "Settings saved successfully.",

        "settings": settings_manager.get()

    })

# ==========================================
# Password Change API
# ==========================================

@api.route(
    "/api/auth/change-password",
    methods=["POST"]
)
def api_change_password():

    # ------------------------------------------------------
    # Check logged-in administrator
    # ------------------------------------------------------

    if not session.get("admin_logged_in"):

        return jsonify({
            "success": False,
            "message": "Authentication required."
        }), 401

    # ------------------------------------------------------
    # Read request
    # ------------------------------------------------------

    data = request.get_json()

    if not data:

        return jsonify({
            "success": False,
            "message": "No data received."
        }), 400

    current_password = data.get(
        "current_password",
        ""
    )

    new_password = data.get(
        "new_password",
        ""
    )

    confirm_password = data.get(
        "confirm_password",
        ""
    )

    # ------------------------------------------------------
    # Validate fields
    # ------------------------------------------------------

    if not current_password:

        return jsonify({
            "success": False,
            "message": "Current password is required."
        }), 400

    if not new_password:

        return jsonify({
            "success": False,
            "message": "New password is required."
        }), 400

    if not confirm_password:

        return jsonify({
            "success": False,
            "message": "Please confirm the new password."
        }), 400

    # ------------------------------------------------------
    # Confirm password
    # ------------------------------------------------------

    if new_password != confirm_password:

        return jsonify({
            "success": False,
            "message": "New passwords do not match."
        }), 400

    # ------------------------------------------------------
    # Get logged-in username
    # ------------------------------------------------------

    username = session.get(
        "admin_username"
    )

    if not username:

        return jsonify({
            "success": False,
            "message": "Administrator session is invalid."
        }), 401

    # ------------------------------------------------------
    # Change password
    # ------------------------------------------------------

    result = change_password(
        username,
        current_password,
        new_password
    )

    # ------------------------------------------------------
    # If successful, invalidate session
    # ------------------------------------------------------

    if result.get("success"):

        session.clear()

        return jsonify({
            "success": True,
            "message": (
                "Password changed successfully. "
                "Please log in again."
            ),
            "logout_required": True
        })

    return jsonify(result), 400


# ==========================================
# Monitoring API
# ==========================================

@api.route("/api/monitoring")
def api_monitoring():

    try:

        return jsonify({

        "success": True,

        "timestamp": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),

        "data": monitor.summary(),

        "security": {

            "summary":
                security_events.summary(),

            "events":
                security_events.get_events(20)

        }

    })

    except Exception as e:

        return jsonify({

            "success": False,

            "message": str(e),

            "data": {

                "cpu": 0,

                "ram": 0,

                "disk": 0,

                "network": {},

                "interfaces": [],

                "top_traffic": [],

                "packet_count": 0

            }

        }), 500


# ==========================================
# Dedicated Traffic API
# ==========================================

@api.route("/api/traffic")
def api_traffic():

    try:

        traffic = monitor.top_traffic()

        return jsonify({

            "success": True,

            "timestamp": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            ),

            "packet_count": getattr(
                monitor,
                "packet_count",
                0
            ),

            "top_traffic": traffic

        })

    except Exception as e:

        return jsonify({

            "success": False,

            "message": str(e),

            "packet_count": 0,

            "top_traffic": []

        }), 500

# ==========================================
# Per-Device Traffic API
# ==========================================

@api.route("/api/device-traffic")
def api_device_traffic():

    try:

        # ------------------------------------------
        # Sentinel-side devices
        # ------------------------------------------

        devices = monitor.device_traffic_summary()

        if not isinstance(devices, list):
            devices = []


        # ------------------------------------------
        # Raspberry Pi Wi-Fi telemetry
        # ------------------------------------------

        pi_url = "http://10.50.0.58:8765/clients"

        try:

            request = urllib.request.Request(
                pi_url,
                headers={
                    "Accept": "application/json"
                }
            )

            with urllib.request.urlopen(
                request,
                timeout=2
            ) as response:

                pi_data = json.loads(
                    response.read().decode("utf-8")
                )

            if pi_data.get("success"):

                for client in pi_data.get(
                    "clients",
                    []
                ):

                    ip = client.get(
                        "ip",
                        ""
                    )

                    if not ip:
                        continue


                    # Don't duplicate a device
                    if any(
                        device.get("ip") == ip
                        for device in devices
                    ):
                        continue


                    rx_packets = int(
                        client.get(
                            "rx_packets",
                            0
                        ) or 0
                    )

                    tx_packets = int(
                        client.get(
                            "tx_packets",
                            0
                        ) or 0
                    )

                    rx_bytes = int(
                        client.get(
                            "rx_bytes",
                            0
                        ) or 0
                    )

                    tx_bytes = int(
                        client.get(
                            "tx_bytes",
                            0
                        ) or 0
                    )


                    devices.append({

                        "hostname":
                            client.get(
                                "hostname",
                                "Unknown Device"
                            ),

                        "ip":
                            ip,

                        "mac":
                            client.get(
                                "mac",
                                "Unknown"
                            ),

                        "state":
                            "CONNECTED",

                        "packets":
                            rx_packets +
                            tx_packets,

                        "bytes":
                            rx_bytes +
                            tx_bytes,

                        "rx_packets":
                            rx_packets,

                        "tx_packets":
                            tx_packets,

                        "rx_bytes":
                            rx_bytes,

                        "tx_bytes":
                            tx_bytes,

                        "connected_seconds":
                            client.get(
                                "connected_seconds",
                                0
                            ),

                        "top_traffic":
                            None,

                        "source":
                            "raspberry_pi"
                    })


        except Exception as pi_error:

            print(
                "[Sentinel] Pi telemetry unavailable:",
                pi_error
            )


        return jsonify({

            "success": True,

            "timestamp":
                datetime.now().strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),

            "devices":
                devices

        })


    except Exception as e:

        print(
            "[Sentinel] Device traffic error:",
            e
        )

        return jsonify({

            "success": False,

            "message": str(e),

            "devices": []

        }), 500

# ==========================================
# Dashboard API
# ==========================================

@api.route("/api/dashboard")
def api_dashboard():

    system = SystemMonitor.get_system_info()

    network = network_monitor.get_summary()

    devices = device_scanner.get_summary()

    firewall_summary = firewall.get_summary()

    log_statistics = logger.statistics()

    log_entries = logger.get_logs(20)

    return jsonify({

        "success": True,

        "timestamp": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),

        "system": system,

        "network": network,

        "devices": devices,

        "firewall": firewall_summary,

        "logs": {

            "statistics": log_statistics,

            "entries": log_entries

        }

    })

# ============================================================
# LOCAL SECURITY INTELLIGENCE
# ============================================================

@api.route("/api/security-intelligence/status", methods=["GET"])
def security_intelligence_status():
    """
    Return the status of Sentinel's local security
    intelligence engine.
    """
    try:
        return jsonify(
            security_intelligence.status()
        )

    except Exception as e:
        print(
            f"[Security Intelligence] Status error: {e}"
        )

        return jsonify({
            "active": False,
            "name": "Sentinel Local Security Intelligence",
            "version": "1.0",
            "mode": "LOCAL_RULE_BASED",
            "external_ai": False,
            "llm": False,
            "cloud_api": False,
            "error": str(e)
        }), 500


@api.route("/api/security-intelligence/analyze", methods=["GET"])
def security_intelligence_analyze():
    """
    Run Sentinel's local deterministic security analysis.
    """
    try:
        result = security_intelligence.analyze()

        return jsonify(result)

    except Exception as e:
        print(
            f"[Security Intelligence] Analysis error: {e}"
        )

        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

# ==========================================
# Security Events API
# ==========================================

@api.route("/api/security-events")
def api_security_events():

    return jsonify({

        "success": True,

        "summary":
            security_events.summary(),

        "events":
            security_events.get_events(50)

    })


# ==========================================
# Security Event Test API
# ==========================================

@api.route("/api/test-security-event")
def api_test_security_event():

    test_ip = "192.0.2.50"

    security_events.add_event(
        "PORT_SCAN",
        test_ip,
        action="TEMPORARILY_BLOCKED",
        duration=60
    )

    print(
        f"[Sentinel Attack Detector] "
        f"Synthetic PORT_SCAN detected from {test_ip}. "
        f"Blocked for 60 seconds."
    )

    return jsonify({
        "success": True,
        "message": "Synthetic PORT_SCAN test triggered.",
        "source_ip": test_ip,
        "type": "PORT_SCAN",
        "action": "TEMPORARILY_BLOCKED",
        "duration": 60
    })