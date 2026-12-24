"""
Sentinel Firewall
Main Flask Application
"""

import os
import secrets

from flask import Flask, session

from backend.routes import main
from backend.api import api


# ==========================================================
# APPLICATION PATHS
# ==========================================================

BASE_DIR = os.path.dirname(
    os.path.abspath(__file__)
)

CONFIG_DIR = os.path.join(
    BASE_DIR,
    "config"
)

SECRET_FILE = os.path.join(
    CONFIG_DIR,
    "sentinel_secret.key"
)


# ==========================================================
# CREATE CONFIG DIRECTORY
# ==========================================================

os.makedirs(
    CONFIG_DIR,
    exist_ok=True
)


# ==========================================================
# LOAD / CREATE FLASK SECRET KEY
# ==========================================================

def get_secret_key():

    # ------------------------------------------------------
    # 1. Environment variable takes priority
    # ------------------------------------------------------

    environment_secret = os.environ.get(
        "SENTINEL_SECRET_KEY"
    )

    if environment_secret:
        return environment_secret


    # ------------------------------------------------------
    # 2. Use existing persistent secret
    # ------------------------------------------------------

    if os.path.exists(SECRET_FILE):

        try:

            with open(
                SECRET_FILE,
                "r"
            ) as f:

                secret = f.read().strip()

            if secret:
                return secret

        except Exception:
            pass


    # ------------------------------------------------------
    # 3. Generate a new persistent secret
    # ------------------------------------------------------

    secret = secrets.token_hex(32)

    try:

        # Create the file with restrictive permissions
        fd = os.open(
            SECRET_FILE,
            os.O_WRONLY |
            os.O_CREAT |
            os.O_TRUNC,
            0o600
        )

        with os.fdopen(
            fd,
            "w"
        ) as f:

            f.write(secret)

    except Exception as e:

        raise RuntimeError(
            f"Unable to create Sentinel secret key: {e}"
        )

    return secret


# ==========================================================
# CREATE FLASK APPLICATION
# ==========================================================

app = Flask(__name__)


# ==========================================================
# SESSION SECURITY
# ==========================================================

app.config["SECRET_KEY"] = get_secret_key()

# JavaScript cannot directly read the session cookie
app.config["SESSION_COOKIE_HTTPONLY"] = True

# Helps protect against cross-site request attacks
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Session expires when the browser session ends
app.config["SESSION_PERMANENT"] = False

# We are currently using HTTP on the local network,
# so SESSION_COOKIE_SECURE must remain False.
app.config["SESSION_COOKIE_SECURE"] = False

# Give the Sentinel session cookie a specific name
app.config["SESSION_COOKIE_NAME"] = "sentinel_session"


def ensure_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)


@app.before_request
def create_csrf_token():
    ensure_csrf_token()


# ==========================================================
# REGISTER BLUEPRINTS
# ==========================================================

app.register_blueprint(main)

app.register_blueprint(api)


# ==========================================================
# APPLICATION START
# ==========================================================

if __name__ == "__main__":

    print()
    print("=" * 60)
    print("        SENTINEL FIREWALL")
    print("        Secure Web Interface")
    print("=" * 60)
    print()
    print("[Sentinel] Flask application starting...")
    print("[Sentinel] Dashboard: http://0.0.0.0:5000")
    print("[Sentinel] Session security: ENABLED")
    print()

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False
    )