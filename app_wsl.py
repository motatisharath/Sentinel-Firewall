"""Sentinel WSL console with signed Windows security policy controls."""
from functools import wraps
import hmac
import json
from pathlib import Path
import secrets

from flask import Blueprint, Flask, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash
from backend.wsl_console import console_state, read_hotspot, traffic_state
from backend.security_control import change

ROOT = Path(__file__).resolve().parent
app = Flask(__name__)
app.config.update(
    SECRET_KEY=secrets.token_hex(32), SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_NAME="sentinel_wsl_preview",
    TRUSTED_HOSTS=["127.0.0.1", "localhost"], MAX_CONTENT_LENGTH=16384,
)
main = Blueprint("main", __name__)
PAGES = {
    "dashboard": ("Overview", "dashboard"), "devices": ("Devices", "devices"),
    "firewall": ("Firewall", "firewall"), "monitoring": ("Monitoring", "monitoring"),
    "logs": ("Activity log", "logs"), "settings": ("Settings", "settings"),
    "security-intelligence": ("Security intelligence", "intelligence"),
}


def require_admin(fn):
    @wraps(fn)
    def decorated(*args, **kwargs):
        if not session.get("admin_logged_in"):
            if request.path.startswith("/api/"):
                return jsonify(success=False, message="Authentication required"), 401
            return redirect(url_for("main.login"))
        return fn(*args, **kwargs)
    return decorated


def login_page(error=None):
    token = session.setdefault("login_csrf", secrets.token_hex(24))
    html = render_template("login.html", error=error)
    return html.replace("</form>", f'<input type="hidden" name="csrf" value="{token}"></form>', 1)


@main.route("/login", methods=["GET", "POST"])
def login():
    if session.get("admin_logged_in"):
        return redirect(url_for("main.dashboard"))
    if request.method == "GET":
        return login_page()
    expected = session.get("login_csrf", "")
    if not expected or not hmac.compare_digest(expected, request.form.get("csrf", "")):
        return login_page("Please refresh the login page and try again."), 400
    try:
        auth = json.loads((ROOT / "config/admin_auth.json").read_text(encoding="utf-8"))
        valid = (request.form.get("username","").strip() == auth["username"]
                 and check_password_hash(auth["password_hash"], request.form.get("password","")))
    except (OSError, ValueError, KeyError, TypeError):
        return login_page("Administrator configuration unavailable."), 503
    if not valid:
        return login_page("Invalid username or password"), 401
    session.clear()
    session["admin_logged_in"] = True
    session["admin_username"] = auth["username"]
    return redirect(url_for("main.dashboard"))


@main.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("main.login"))


def render_page(key):
    title, page = PAGES[key]
    return render_template("wsl_console.html", page=page, title=title, pages=PAGES, csrf=session.setdefault("csrf",secrets.token_hex(24)))


@main.get("/")
@require_admin
def dashboard():
    return render_page("dashboard")


@main.get("/devices", defaults={"key": "devices"})
@main.get("/firewall", defaults={"key": "firewall"})
@main.get("/monitoring", defaults={"key": "monitoring"})
@main.get("/logs", defaults={"key": "logs"})
@main.get("/settings", defaults={"key": "settings"})
@main.get("/security-intelligence", defaults={"key": "security-intelligence"})
@require_admin
def page(key):
    return render_page(key)


@main.get("/api/console")
@require_admin
def api_console():
    return jsonify(console_state())


@main.get("/api/traffic")
@require_admin
def api_traffic():
    snapshot=traffic_state()
    return jsonify(hotspot=snapshot["hotspot"],history=snapshot["history"])


@main.get("/api/hotspot")
@require_admin
def api_hotspot():
    h = read_hotspot()
    return jsonify(success=h["available"], **h)


@main.post("/api/security/action")
@require_admin
def security_action():
    token=session.get("csrf","")
    if not token or not hmac.compare_digest(token,request.headers.get("X-CSRF-Token","")):
        return jsonify(success=False,message="Invalid CSRF token"),403
    try:
        return jsonify(change(request.get_json(silent=True)))
    except ValueError as exc:
        return jsonify(success=False,message=str(exc)),400
    except (RuntimeError,OSError) as exc:
        return jsonify(success=False,message=str(exc)),409


@main.get("/api/dashboard")
@require_admin
def api_dashboard():
    state = console_state()
    h, s = state["hotspot"], state["system"]
    totals = h["totals"]
    stats = dict(bytes_sent=totals["upload_bytes"], bytes_received=totals["download_bytes"],
                 packets_sent=totals["upload_packets"], packets_received=totals["download_packets"],
                 upload_speed=None if totals["upload_bytes_per_second"] is None else totals["upload_bytes_per_second"]/1024,
                 download_speed=None if totals["download_bytes_per_second"] is None else totals["download_bytes_per_second"]/1024)
    return jsonify(success=True, system=s, network=dict(statistics=stats,
        interfaces=[dict(name=h["interface"],ip=h["gateway"],state=h["status"])] if h["available"] else []),
        devices=dict(observed=h["observed_clients"]), firewall=dict(running=state["security"]["ready"], enabled=any(r["state"]=="applied" for r in state["security"]["active_rules"])),
        logs=dict(entries=state["events"]))


@app.after_request
def headers(response):
    if not request.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


app.register_blueprint(main)

if __name__ == "__main__":
    print("Sentinel WSL console: http://127.0.0.1:5000", flush=True)
    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)
